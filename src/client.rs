use std::fmt;
use std::fmt::Write as FmtWrite;
use std::future::poll_fn;
use std::io;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::protocol::response_receiver::{self, BufferedResponseReceiver};
pub use crate::protocol::response_receiver::{
    OwnedArticle, OwnedResponse, bench_streaming_decode_response,
};
use crate::tls::ClientTlsConfig;

use crate::protocol::{
    ArticleRef, CapabilityList, Request, ResponseFrame, ResponseFrameParse,
    ValidatedResponseContent,
};
use crate::terminator::{DOT_TERMINATOR, crlf_normalized_payload_lines};
use crate::{
    Article, ArticleSelector, ArticleTransfer, AuthInfoKind, AuthInfoValue, GroupName, HeaderName,
    ListGroupRange, ListKind, MessageId, NntpDate, NntpTime, RequestKind, StatusCode, Wildmat,
};

pub(crate) const OWNED_RESPONSE_PREALLOC_BYTES: usize = 8 * 1024 * 1024;
const MIN_PENDING_READ_SPARE_BYTES: usize = 256;

/// Article semantics checked by the typed client before returning a response.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ArticleValidation {
    /// Check response framing; validate headers and body only when parsed.
    #[default]
    FramingOnly,
    /// Validate the complete article, headers, and body before returning it.
    Full,
}

/// Options for the client one-connection client prototype.
#[derive(Debug, Clone, Copy)]
pub struct ClientOptions {
    pub read_buffer_bytes: usize,
    pub nodelay: bool,
    pub socket_recv_buffer: usize,
    pub socket_send_buffer: usize,
    pub pipeline_depth: usize,
    /// Eager validation for typed ARTICLE/HEAD/BODY/STAT calls. Raw calls only frame.
    pub article_validation: ArticleValidation,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            read_buffer_bytes: crate::CLIENT_READER_CAPACITY,
            nodelay: true,
            socket_recv_buffer: 0,
            socket_send_buffer: 0,
            pipeline_depth: 64,
            article_validation: ArticleValidation::default(),
        }
    }
}

/// Primary request-specific client surface for client NNTP calls.
#[derive(Debug, Clone)]
pub struct Client {
    connection: ClientConnection,
    article_validation: ArticleValidation,
}

impl Client {
    /// Connect and consume the NNTP greeting.
    pub async fn connect(addr: SocketAddr) -> Result<Self, ClientError> {
        Self::connect_with_options(addr, ClientOptions::default()).await
    }

    /// Connect with explicit socket and buffer options.
    pub async fn connect_with_options(
        addr: SocketAddr,
        options: ClientOptions,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            connection: ClientConnection::connect_with_options(addr, options).await?,
            article_validation: options.article_validation,
        })
    }

    /// Connect over TLS with explicit socket, buffer, and TLS options.
    pub async fn connect_tls_with_options(
        addr: SocketAddr,
        options: ClientOptions,
        tls: ClientTlsConfig,
    ) -> Result<Self, ClientError> {
        Ok(Self {
            connection: ClientConnection::connect_tls_with_options(addr, options, tls).await?,
            article_validation: options.article_validation,
        })
    }

    /// Execute a client article-style request directly and return a client owned article-style response.
    pub async fn execute(&self, request: Request<'static>) -> Result<OwnedArticle, ClientError> {
        let response = self.connection.execute(request).await?;
        OwnedArticle::from_response(response, self.article_validation)
    }

    /// Execute a client request directly and return the completed request/response pair.
    pub async fn execute_exchange(
        &self,
        request: Request<'static>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let exchange = self.connection.execute_exchange(request).await?;
        Ok(OwnedArticleExchange {
            request: exchange.request,
            article: OwnedArticle::from_response(exchange.response, self.article_validation)?,
        })
    }

    /// Execute a client request directly and return the owned raw response frame.
    pub async fn execute_raw(
        &self,
        request: Request<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.connection.execute(request).await
    }

    /// Execute a client request directly and return the completed raw request/response pair.
    pub async fn execute_raw_exchange(
        &self,
        request: Request<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.connection.execute_exchange(request).await
    }

    /// Send an ARTICLE request and return a client owned article response.
    pub async fn article(&self, message_id: impl AsRef<str>) -> Result<OwnedArticle, ClientError> {
        let request = Request::article(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute(request).await
    }

    /// Send an ARTICLE request for the current article and return a client owned article response.
    pub async fn article_current(&self) -> Result<OwnedArticle, ClientError> {
        self.execute(Request::article_current()).await
    }

    /// Send an ARTICLE request using a numeric/message-id selector and return a client owned article response.
    pub async fn article_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticle, ClientError> {
        let request =
            Request::article_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send an ARTICLE request and return the completed request/response pair.
    pub async fn article_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request = Request::article(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_exchange(request).await
    }

    /// Send an ARTICLE request for the current article and return the completed request/response pair.
    pub async fn article_current_exchange(&self) -> Result<OwnedArticleExchange, ClientError> {
        self.execute_exchange(Request::article_current()).await
    }

    /// Send an ARTICLE request using a numeric/message-id selector and return the completed request/response pair.
    pub async fn article_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request =
            Request::article_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a BODY request and return a client owned article-style response.
    pub async fn body(&self, message_id: impl AsRef<str>) -> Result<OwnedArticle, ClientError> {
        let request = Request::body(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute(request).await
    }

    /// Send a BODY request for the current article and return a client owned article-style response.
    pub async fn body_current(&self) -> Result<OwnedArticle, ClientError> {
        self.execute(Request::body_current()).await
    }

    /// Send a BODY request using a numeric/message-id selector and return a client owned article-style response.
    pub async fn body_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticle, ClientError> {
        let request =
            Request::body_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a BODY request and return the completed request/response pair.
    pub async fn body_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request = Request::body(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_exchange(request).await
    }

    /// Send a BODY request for the current article and return the completed request/response pair.
    pub async fn body_current_exchange(&self) -> Result<OwnedArticleExchange, ClientError> {
        self.execute_exchange(Request::body_current()).await
    }

    /// Send a BODY request using a numeric/message-id selector and return the completed request/response pair.
    pub async fn body_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request =
            Request::body_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a HEAD request and return a client owned article-style response.
    pub async fn head(&self, message_id: impl AsRef<str>) -> Result<OwnedArticle, ClientError> {
        let request = Request::head(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute(request).await
    }

    /// Send a HEAD request for the current article and return a client owned article-style response.
    pub async fn head_current(&self) -> Result<OwnedArticle, ClientError> {
        self.execute(Request::head_current()).await
    }

    /// Send a HEAD request using a numeric/message-id selector and return a client owned article-style response.
    pub async fn head_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticle, ClientError> {
        let request =
            Request::head_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a HEAD request and return the completed request/response pair.
    pub async fn head_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request = Request::head(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_exchange(request).await
    }

    /// Send a HEAD request for the current article and return the completed request/response pair.
    pub async fn head_current_exchange(&self) -> Result<OwnedArticleExchange, ClientError> {
        self.execute_exchange(Request::head_current()).await
    }

    /// Send a HEAD request using a numeric/message-id selector and return the completed request/response pair.
    pub async fn head_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request =
            Request::head_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a STAT request and return a client owned article-style response.
    pub async fn stat(&self, message_id: impl AsRef<str>) -> Result<OwnedArticle, ClientError> {
        let request = Request::stat(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute(request).await
    }

    /// Send a STAT request for the current article and return a client owned article-style response.
    pub async fn stat_current(&self) -> Result<OwnedArticle, ClientError> {
        self.execute(Request::stat_current()).await
    }

    /// Send a STAT request using a numeric/message-id selector and return a client owned article-style response.
    pub async fn stat_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticle, ClientError> {
        let request =
            Request::stat_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a STAT request and return the completed request/response pair.
    pub async fn stat_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request = Request::stat(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_exchange(request).await
    }

    /// Send a STAT request for the current article and return the completed request/response pair.
    pub async fn stat_current_exchange(&self) -> Result<OwnedArticleExchange, ClientError> {
        self.execute_exchange(Request::stat_current()).await
    }

    /// Send a STAT request using a numeric/message-id selector and return the completed request/response pair.
    pub async fn stat_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedArticleExchange, ClientError> {
        let request =
            Request::stat_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a GROUP request and return the owned raw response frame.
    pub async fn group(&self, group: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::group(group).map_err(|_| ClientError::InvalidGroupName)?;
        self.execute_raw(request).await
    }

    /// Send a GROUP request and return the completed raw request/response pair.
    pub async fn group_exchange(
        &self,
        group: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::group(group).map_err(|_| ClientError::InvalidGroupName)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LISTGROUP request and return the owned raw response frame.
    pub async fn listgroup(&self, group: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::listgroup(group).map_err(|_| ClientError::InvalidGroupName)?;
        self.execute_raw(request).await
    }

    /// Send a LISTGROUP request for the current selected group and return the owned raw response frame.
    pub async fn listgroup_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::listgroup_current()).await
    }

    /// Send a LISTGROUP request with explicit group and range arguments and return the owned raw response frame.
    pub async fn listgroup_group_range(
        &self,
        group: impl AsRef<str>,
        range: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::listgroup_group_range(group, range).map_err(ClientError::from)?;
        self.execute_raw(request).await
    }

    /// Send a LISTGROUP request and return the completed raw request/response pair.
    pub async fn listgroup_exchange(
        &self,
        group: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::listgroup(group).map_err(|_| ClientError::InvalidGroupName)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LISTGROUP request for the current selected group and return the completed raw request/response pair.
    pub async fn listgroup_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::listgroup_current())
            .await
    }

    /// Send a LISTGROUP request with explicit group and range arguments and return the completed raw request/response pair.
    pub async fn listgroup_group_range_exchange(
        &self,
        group: impl AsRef<str>,
        range: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::listgroup_group_range(group, range).map_err(ClientError::from)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LAST request and return the owned raw response frame.
    pub async fn last(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::last()).await
    }

    /// Send a LAST request and return the completed raw request/response pair.
    pub async fn last_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::last()).await
    }

    /// Send a NEXT request and return the owned raw response frame.
    pub async fn next(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::next()).await
    }

    /// Send a NEXT request and return the completed raw request/response pair.
    pub async fn next_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::next()).await
    }

    /// Send a NEWGROUPS request and return the owned raw response frame.
    pub async fn newgroups(
        &self,
        date: impl AsRef<str>,
        time: impl AsRef<str>,
        gmt: bool,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::newgroups(date, time, gmt).map_err(ClientError::from)?;
        self.execute_raw(request).await
    }

    /// Send a NEWGROUPS request and return the completed raw request/response pair.
    pub async fn newgroups_exchange(
        &self,
        date: impl AsRef<str>,
        time: impl AsRef<str>,
        gmt: bool,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::newgroups(date, time, gmt).map_err(ClientError::from)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a NEWNEWS request and return the owned raw response frame.
    pub async fn newnews(
        &self,
        wildmat: impl AsRef<str>,
        date: impl AsRef<str>,
        time: impl AsRef<str>,
        gmt: bool,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::newnews(wildmat, date, time, gmt).map_err(ClientError::from)?;
        self.execute_raw(request).await
    }

    /// Send a NEWNEWS request and return the completed raw request/response pair.
    pub async fn newnews_exchange(
        &self,
        wildmat: impl AsRef<str>,
        date: impl AsRef<str>,
        time: impl AsRef<str>,
        gmt: bool,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::newnews(wildmat, date, time, gmt).map_err(ClientError::from)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a POST request and return the owned raw response frame.
    pub async fn post(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::post()).await
    }

    /// Send a POST request and return the completed raw request/response pair.
    pub async fn post_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::post()).await
    }

    /// Send an IHAVE request and return the owned raw response frame.
    pub async fn ihave(&self, message_id: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::ihave(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw(request).await
    }

    /// Send an IHAVE request and return the completed raw request/response pair.
    pub async fn ihave_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::ihave(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw_exchange(request).await
    }

    /// Send `POST`, then the article only if the peer answers 340.
    pub async fn post_article(
        &self,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedResponse, ClientError> {
        self.connection
            .post_article(ArticleTransfer::from_owned(article.as_ref()))
            .await
    }

    /// Send `POST` and return the final response pair. The article is written only after 340.
    pub async fn post_article_exchange(
        &self,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedExchange, ClientError> {
        self.connection
            .post_article_exchange(ArticleTransfer::from_owned(article.as_ref()))
            .await
    }

    /// Send `IHAVE`, then the article only if the peer answers 335.
    pub async fn ihave_article(
        &self,
        message_id: impl AsRef<str>,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedResponse, ClientError> {
        let Request::Ihave { message_id } =
            Request::ihave(message_id).map_err(|_| ClientError::InvalidMessageId)?
        else {
            return Err(ClientError::InvalidMessageId);
        };
        self.connection
            .ihave_article(message_id, ArticleTransfer::from_owned(article.as_ref()))
            .await
    }

    /// Send `IHAVE` and return the final response pair. The article is written only after 335.
    pub async fn ihave_article_exchange(
        &self,
        message_id: impl AsRef<str>,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedExchange, ClientError> {
        let Request::Ihave { message_id } =
            Request::ihave(message_id).map_err(|_| ClientError::InvalidMessageId)?
        else {
            return Err(ClientError::InvalidMessageId);
        };
        self.connection
            .ihave_article_exchange(message_id, ArticleTransfer::from_owned(article.as_ref()))
            .await
    }

    /// Send a CHECK request and return the owned raw response frame.
    pub async fn check(&self, message_id: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::check(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw(request).await
    }

    /// Send a CHECK request and return the completed raw request/response pair.
    pub async fn check_exchange(
        &self,
        message_id: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::check(message_id).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a TAKETHIS request and return the owned raw response frame.
    pub async fn takethis(
        &self,
        message_id: impl AsRef<str>,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::takethis(message_id, article).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw(request).await
    }

    /// Send a TAKETHIS request and return the completed raw request/response pair.
    pub async fn takethis_exchange(
        &self,
        message_id: impl AsRef<str>,
        article: impl AsRef<[u8]>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::takethis(message_id, article).map_err(|_| ClientError::InvalidMessageId)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an AUTHINFO USER request and return the owned raw response frame.
    pub async fn authinfo_user(
        &self,
        value: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::authinfo_user(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw(request).await
    }

    /// Send an AUTHINFO USER request with byte-oriented RFC 4643 B-CHAR data.
    pub async fn authinfo_user_bytes(
        &self,
        value: impl AsRef<[u8]>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::authinfo_user_bytes(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw(request).await
    }

    /// Send an AUTHINFO USER request and return the completed raw request/response pair.
    pub async fn authinfo_user_exchange(
        &self,
        value: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::authinfo_user(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an AUTHINFO USER request with byte-oriented RFC 4643 B-CHAR data.
    pub async fn authinfo_user_bytes_exchange(
        &self,
        value: impl AsRef<[u8]>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::authinfo_user_bytes(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an AUTHINFO PASS request and return the owned raw response frame.
    pub async fn authinfo_pass(
        &self,
        value: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::authinfo_pass(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw(request).await
    }

    /// Send an AUTHINFO PASS request with byte-oriented RFC 4643 B-CHAR data.
    pub async fn authinfo_pass_bytes(
        &self,
        value: impl AsRef<[u8]>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::authinfo_pass_bytes(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw(request).await
    }

    /// Send an AUTHINFO PASS request and return the completed raw request/response pair.
    pub async fn authinfo_pass_exchange(
        &self,
        value: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::authinfo_pass(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an AUTHINFO PASS request with byte-oriented RFC 4643 B-CHAR data.
    pub async fn authinfo_pass_bytes_exchange(
        &self,
        value: impl AsRef<[u8]>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::authinfo_pass_bytes(value).map_err(|_| ClientError::InvalidAuthInfoValue)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a STARTTLS request and return the owned raw response frame.
    pub async fn starttls(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::starttls()).await
    }

    /// Send a STARTTLS request and return the completed raw request/response pair.
    pub async fn starttls_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::starttls()).await
    }

    /// Send an OVER request and return the owned raw response frame.
    pub async fn over(&self, selector: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::over(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_raw(request).await
    }

    /// Send an OVER request for the current article and return the owned raw response frame.
    pub async fn over_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::over_current()).await
    }

    /// Send an OVER request and return the completed raw request/response pair.
    pub async fn over_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::over(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an OVER request for the current article and return the completed raw request/response pair.
    pub async fn over_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::over_current()).await
    }

    /// Send an XOVER request and return the owned raw response frame.
    pub async fn xover(&self, selector: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::xover(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_raw(request).await
    }

    /// Send an XOVER request for the current article and return the owned raw response frame.
    pub async fn xover_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::xover_current()).await
    }

    /// Send an XOVER request and return the completed raw request/response pair.
    pub async fn xover_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::xover(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an XOVER request for the current article and return the completed raw request/response pair.
    pub async fn xover_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::xover_current()).await
    }

    /// Send an HDR request and return the owned raw response frame.
    pub async fn hdr(
        &self,
        header: impl AsRef<str>,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::hdr(header, selector).map_err(ClientError::from)?;
        self.execute_raw(request).await
    }

    /// Send an HDR request for the current article and return the owned raw response frame.
    pub async fn hdr_current(&self, header: impl AsRef<str>) -> Result<OwnedResponse, ClientError> {
        let request = Request::hdr_current(header).map_err(|_| ClientError::InvalidHeaderName)?;
        self.execute_raw(request).await
    }

    /// Send an HDR request and return the completed raw request/response pair.
    pub async fn hdr_exchange(
        &self,
        header: impl AsRef<str>,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::hdr(header, selector).map_err(ClientError::from)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an HDR request for the current article and return the completed raw request/response pair.
    pub async fn hdr_current_exchange(
        &self,
        header: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::hdr_current(header).map_err(|_| ClientError::InvalidHeaderName)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an XHDR request and return the owned raw response frame.
    pub async fn xhdr(
        &self,
        header: impl AsRef<str>,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::xhdr(header, selector).map_err(ClientError::from)?;
        self.execute_raw(request).await
    }

    /// Send an XHDR request for the current article and return the owned raw response frame.
    pub async fn xhdr_current(
        &self,
        header: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request = Request::xhdr_current(header).map_err(|_| ClientError::InvalidHeaderName)?;
        self.execute_raw(request).await
    }

    /// Send an XHDR request and return the completed raw request/response pair.
    pub async fn xhdr_exchange(
        &self,
        header: impl AsRef<str>,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::xhdr(header, selector).map_err(ClientError::from)?;
        self.execute_raw_exchange(request).await
    }

    /// Send an XHDR request for the current article and return the completed raw request/response pair.
    pub async fn xhdr_current_exchange(
        &self,
        header: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request = Request::xhdr_current(header).map_err(|_| ClientError::InvalidHeaderName)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LIST request and return the owned raw response frame.
    pub async fn list(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list()).await
    }

    /// Send a LIST request and return the completed raw request/response pair.
    pub async fn list_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list()).await
    }

    /// Send a LIST ACTIVE request and return the owned raw response frame.
    pub async fn list_active(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_active()).await
    }

    /// Send a LIST ACTIVE request and return the completed raw request/response pair.
    pub async fn list_active_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_active()).await
    }

    /// Send a LIST ACTIVE [wildmat] request and return the owned raw response frame.
    pub async fn list_active_wildmat(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::list_active_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw(request).await
    }

    /// Send a LIST ACTIVE [wildmat] request and return the completed raw request/response pair.
    pub async fn list_active_wildmat_exchange(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::list_active_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LIST ACTIVE.TIMES request and return the owned raw response frame.
    pub async fn list_active_times(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_active_times()).await
    }

    /// Send a LIST ACTIVE.TIMES request and return the completed raw request/response pair.
    pub async fn list_active_times_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_active_times())
            .await
    }

    /// Send a LIST ACTIVE.TIMES [wildmat] request and return the owned raw response frame.
    pub async fn list_active_times_wildmat(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::list_active_times_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw(request).await
    }

    /// Send a LIST ACTIVE.TIMES [wildmat] request and return the completed raw request/response pair.
    pub async fn list_active_times_wildmat_exchange(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::list_active_times_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LIST NEWSGROUPS request and return the owned raw response frame.
    pub async fn list_newsgroups(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_newsgroups()).await
    }

    /// Send a LIST NEWSGROUPS request and return the completed raw request/response pair.
    pub async fn list_newsgroups_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_newsgroups()).await
    }

    /// Send a LIST NEWSGROUPS [wildmat] request and return the owned raw response frame.
    pub async fn list_newsgroups_wildmat(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::list_newsgroups_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw(request).await
    }

    /// Send a LIST NEWSGROUPS [wildmat] request and return the completed raw request/response pair.
    pub async fn list_newsgroups_wildmat_exchange(
        &self,
        wildmat: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::list_newsgroups_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)?;
        self.execute_raw_exchange(request).await
    }

    /// Send a LIST OVERVIEW.FMT request and return the owned raw response frame.
    pub async fn list_overview_fmt(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_overview_fmt()).await
    }

    /// Send a LIST OVERVIEW.FMT request and return the completed raw request/response pair.
    pub async fn list_overview_fmt_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_overview_fmt())
            .await
    }

    /// Send a LIST HEADERS request and return the owned raw response frame.
    pub async fn list_headers(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_headers()).await
    }

    /// Send a LIST HEADERS request and return the completed raw request/response pair.
    pub async fn list_headers_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_headers()).await
    }

    /// Send a LIST DISTRIB.PATS request and return the owned raw response frame.
    pub async fn list_distrib_pats(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::list_distrib_pats()).await
    }

    /// Send a LIST DISTRIB.PATS request and return the completed raw request/response pair.
    pub async fn list_distrib_pats_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::list_distrib_pats())
            .await
    }

    /// Send a HELP request and return the owned raw response frame.
    pub async fn help(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::help()).await
    }

    /// Send a HELP request and return the completed raw request/response pair.
    pub async fn help_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::help()).await
    }

    /// Send a CAPABILITIES request and return the owned raw response frame.
    pub async fn capabilities(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::capabilities()).await
    }

    /// Send a CAPABILITIES request and return the completed raw request/response pair.
    pub async fn capabilities_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::capabilities()).await
    }

    /// Return the capability list stored for this connection.
    ///
    /// The call sends no command. `None` means no 101 list is stored:
    /// `CAPABILITIES` has not completed, or `AUTHINFO` status 281 or 283,
    /// `MODE READER`, or `STARTTLS` has cleared it. A command that requires a
    /// capability preflight sends `CAPABILITIES` when this list is absent, and
    /// a 101 response replaces it.
    pub async fn capability_state(&self) -> Option<CapabilityList> {
        self.connection.capability_state().await
    }

    /// Send a DATE request and return the owned raw response frame.
    pub async fn date(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::date()).await
    }

    /// Send a DATE request and return the completed raw request/response pair.
    pub async fn date_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::date()).await
    }

    /// Send a MODE READER request and return the owned raw response frame.
    pub async fn mode_reader(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::mode_reader()).await
    }

    /// Send a MODE READER request and return the completed raw request/response pair.
    pub async fn mode_reader_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::mode_reader()).await
    }

    /// Send a MODE STREAM request and return the owned raw response frame.
    pub async fn mode_stream(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::mode_stream()).await
    }

    /// Send a MODE STREAM request and return the completed raw request/response pair.
    pub async fn mode_stream_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::mode_stream()).await
    }

    /// Send a QUIT request and return the owned raw response frame.
    pub async fn quit(&self) -> Result<OwnedResponse, ClientError> {
        self.execute_raw(Request::quit()).await
    }

    /// Send a QUIT request and return the completed raw request/response pair.
    pub async fn quit_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_raw_exchange(Request::quit()).await
    }

    /// Access the lower-level raw-frame connection.
    #[must_use]
    pub fn connection(&self) -> &ClientConnection {
        &self.connection
    }
}

/// One TCP connection exposing request-specific async methods.
#[derive(Debug, Clone)]
pub struct ClientConnection {
    inner: Arc<ConnectionHandle>,
}

impl ClientConnection {
    /// Connect and consume the NNTP greeting.
    pub async fn connect(addr: SocketAddr) -> Result<Self, ClientError> {
        Self::connect_with_options(addr, ClientOptions::default()).await
    }

    /// Connect with explicit socket and buffer options.
    pub async fn connect_with_options(
        addr: SocketAddr,
        options: ClientOptions,
    ) -> Result<Self, ClientError> {
        let mut stream = crate::connect_client_socket(
            addr,
            options.nodelay,
            options.socket_recv_buffer,
            options.socket_send_buffer,
        )
        .await?;
        crate::read_greeting(&mut stream).await?;
        let (reader, writer) = stream.into_split();
        Ok(Self::from_split(reader, writer, options))
    }

    /// Connect over TLS with explicit socket, buffer, and TLS options.
    pub async fn connect_tls_with_options(
        addr: SocketAddr,
        options: ClientOptions,
        tls: ClientTlsConfig,
    ) -> Result<Self, ClientError> {
        let socket = crate::connect_client_socket(
            addr,
            options.nodelay,
            options.socket_recv_buffer,
            options.socket_send_buffer,
        )
        .await?;
        let connector = TlsConnector::from(tls.config);
        let mut stream = connector.connect(tls.server_name, socket).await?;
        crate::read_greeting(&mut stream).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self::from_split(reader, writer, options))
    }

    fn from_split<R, W>(reader: R, writer: W, options: ClientOptions) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (request_tx, request_rx) = mpsc::channel(options.pipeline_depth.max(1));
        let (inflight_tx, inflight_rx) = mpsc::channel(options.pipeline_depth.max(1));
        let poisoned = Arc::new(Mutex::new(None));
        let read_chunk_bytes = options
            .read_buffer_bytes
            .max(crate::terminator::TERMINATOR_TAIL_SIZE);

        let gate = Arc::new(PipelineGate::new());
        let capability_list = Arc::new(Mutex::new(None));
        let writer_task = tokio::spawn(run_writer_task(
            writer,
            request_rx,
            inflight_tx,
            poisoned.clone(),
            Arc::clone(&gate),
        ));
        let writer_abort = writer_task.abort_handle();
        let reader_task = tokio::spawn(run_reader_task(
            reader,
            read_chunk_bytes,
            inflight_rx,
            poisoned.clone(),
            writer_abort,
            Arc::clone(&gate),
            Arc::clone(&capability_list),
        ));

        Self {
            inner: Arc::new(ConnectionHandle {
                request_tx,
                poisoned,
                capability_list,
                capabilities_probe: Arc::new(Mutex::new(())),
                send_barrier: Arc::new(Mutex::new(())),
                gate,
                writer_task,
                reader_task,
            }),
        }
    }

    /// Send an ARTICLE request and return the owned response frame.
    pub async fn article(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Article {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send an ARTICLE request and return the completed request/response pair.
    pub async fn article_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Article {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send an ARTICLE request for the current article and return the owned response frame.
    pub async fn article_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::article_current()).await
    }

    /// Send an ARTICLE request using a numeric or explicit message-id selector and return the owned response frame.
    pub async fn article_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::article_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send an ARTICLE request for the current article and return the completed request/response pair.
    pub async fn article_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::article_current()).await
    }

    /// Send an ARTICLE request using a numeric or explicit message-id selector and return the completed request/response pair.
    pub async fn article_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::article_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a BODY request and return the owned response frame.
    pub async fn body(&self, message_id: MessageId<'static>) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Body {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a BODY request and return the completed request/response pair.
    pub async fn body_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Body {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a BODY request for the current article and return the owned response frame.
    pub async fn body_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::body_current()).await
    }

    /// Send a BODY request using a numeric or explicit message-id selector and return the owned response frame.
    pub async fn body_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::body_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a BODY request for the current article and return the completed request/response pair.
    pub async fn body_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::body_current()).await
    }

    /// Send a BODY request using a numeric or explicit message-id selector and return the completed request/response pair.
    pub async fn body_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::body_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a HEAD request and return the owned response frame.
    pub async fn head(&self, message_id: MessageId<'static>) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Head {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a HEAD request and return the completed request/response pair.
    pub async fn head_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Head {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a HEAD request for the current article and return the owned response frame.
    pub async fn head_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::head_current()).await
    }

    /// Send a HEAD request using a numeric or explicit message-id selector and return the owned response frame.
    pub async fn head_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::head_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a HEAD request for the current article and return the completed request/response pair.
    pub async fn head_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::head_current()).await
    }

    /// Send a HEAD request using a numeric or explicit message-id selector and return the completed request/response pair.
    pub async fn head_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::head_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a STAT request and return the owned response frame.
    pub async fn stat(&self, message_id: MessageId<'static>) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Stat {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a STAT request and return the completed request/response pair.
    pub async fn stat_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Stat {
            article_ref: ArticleRef::MessageId(message_id),
        })
        .await
    }

    /// Send a STAT request for the current article and return the owned response frame.
    pub async fn stat_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::stat_current()).await
    }

    /// Send a STAT request using a numeric or explicit message-id selector and return the owned response frame.
    pub async fn stat_selector(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedResponse, ClientError> {
        let request =
            Request::stat_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute(request).await
    }

    /// Send a STAT request for the current article and return the completed request/response pair.
    pub async fn stat_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::stat_current()).await
    }

    /// Send a STAT request using a numeric or explicit message-id selector and return the completed request/response pair.
    pub async fn stat_selector_exchange(
        &self,
        selector: impl AsRef<str>,
    ) -> Result<OwnedExchange, ClientError> {
        let request =
            Request::stat_selector(selector).map_err(|_| ClientError::InvalidArticleSelector)?;
        self.execute_exchange(request).await
    }

    /// Send a GROUP request and return the owned response frame.
    pub async fn group(&self, group: GroupName<'static>) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Group { group }).await
    }

    /// Send a GROUP request and return the completed request/response pair.
    pub async fn group_exchange(
        &self,
        group: GroupName<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Group { group }).await
    }

    /// Send a LISTGROUP request and return the owned response frame.
    pub async fn listgroup(&self, group: GroupName<'static>) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::listgroup(group.as_str()).map_err(|_| ClientError::InvalidGroupName)?)
            .await
    }

    /// Send a LISTGROUP request for the current selected group and return the owned response frame.
    pub async fn listgroup_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::listgroup_current()).await
    }

    /// Send a LISTGROUP request with explicit group and range arguments and return the owned response frame.
    pub async fn listgroup_group_range(
        &self,
        group: GroupName<'static>,
        range: ListGroupRange<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(
            Request::listgroup_group_range(group.as_str(), range.as_str())
                .map_err(ClientError::from)?,
        )
        .await
    }

    /// Send a LISTGROUP request and return the completed request/response pair.
    pub async fn listgroup_exchange(
        &self,
        group: GroupName<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(
            Request::listgroup(group.as_str()).map_err(|_| ClientError::InvalidGroupName)?,
        )
        .await
    }

    /// Send a LISTGROUP request for the current selected group and return the completed request/response pair.
    pub async fn listgroup_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::listgroup_current()).await
    }

    /// Send a LISTGROUP request with explicit group and range arguments and return the completed request/response pair.
    pub async fn listgroup_group_range_exchange(
        &self,
        group: GroupName<'static>,
        range: ListGroupRange<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(
            Request::listgroup_group_range(group.as_str(), range.as_str())
                .map_err(ClientError::from)?,
        )
        .await
    }

    /// Send a LAST request and return the owned response frame.
    pub async fn last(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Last).await
    }

    /// Send a LAST request and return the completed request/response pair.
    pub async fn last_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Last).await
    }

    /// Send a NEXT request and return the owned response frame.
    pub async fn next(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Next).await
    }

    /// Send a NEXT request and return the completed request/response pair.
    pub async fn next_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Next).await
    }

    /// Send a NEWGROUPS request and return the owned response frame.
    pub async fn newgroups(
        &self,
        date: NntpDate<'static>,
        time: NntpTime<'static>,
        gmt: bool,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::NewGroups { date, time, gmt }).await
    }

    /// Send a NEWGROUPS request and return the completed request/response pair.
    pub async fn newgroups_exchange(
        &self,
        date: NntpDate<'static>,
        time: NntpTime<'static>,
        gmt: bool,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::NewGroups { date, time, gmt })
            .await
    }

    /// Send a NEWNEWS request and return the owned response frame.
    pub async fn newnews(
        &self,
        wildmat: Wildmat<'static>,
        date: NntpDate<'static>,
        time: NntpTime<'static>,
        gmt: bool,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::NewNews {
            wildmat,
            date,
            time,
            gmt,
        })
        .await
    }

    /// Send a NEWNEWS request and return the completed request/response pair.
    pub async fn newnews_exchange(
        &self,
        wildmat: Wildmat<'static>,
        date: NntpDate<'static>,
        time: NntpTime<'static>,
        gmt: bool,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::NewNews {
            wildmat,
            date,
            time,
            gmt,
        })
        .await
    }

    /// Send a POST request and return the owned response frame.
    pub async fn post(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Post).await
    }

    /// Send a POST request and return the completed request/response pair.
    pub async fn post_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Post).await
    }

    /// Send an IHAVE request and return the owned response frame.
    pub async fn ihave(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Ihave { message_id }).await
    }

    /// Send an IHAVE request and return the completed request/response pair.
    pub async fn ihave_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Ihave { message_id }).await
    }

    /// Send `POST`, then the article only if the peer answers 340.
    ///
    /// Status 440, or any other non-340 response, is returned as-is and the article stays local.
    /// The connection stays exclusive until that interim rejection or the final post response.
    pub async fn post_article(
        &self,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.queue_continuation(Request::Post, article)
            .await?
            .receive()
            .await
    }

    /// Send `POST` and return the final response pair. The article is written only after 340.
    pub async fn post_article_exchange(
        &self,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.queue_continuation_exchange(Request::Post, article)
            .await?
            .receive()
            .await
    }

    /// Send `IHAVE`, then the article only if the peer answers 335.
    ///
    /// Status 435, or any other non-335 response, is returned as-is and the article stays local.
    pub async fn ihave_article(
        &self,
        message_id: MessageId<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.queue_continuation(Request::Ihave { message_id }, article)
            .await?
            .receive()
            .await
    }

    /// Send `IHAVE` and return the final response pair. The article is written only after 335.
    pub async fn ihave_article_exchange(
        &self,
        message_id: MessageId<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.queue_continuation_exchange(Request::Ihave { message_id }, article)
            .await?
            .receive()
            .await
    }

    /// Send a CHECK request and return the owned response frame.
    pub async fn check(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Check { message_id }).await
    }

    /// Send a CHECK request and return the completed request/response pair.
    pub async fn check_exchange(
        &self,
        message_id: MessageId<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Check { message_id }).await
    }

    /// Send a TAKETHIS request and return the owned response frame.
    pub async fn takethis(
        &self,
        message_id: MessageId<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::TakeThis {
            message_id,
            article,
        })
        .await
    }

    /// Send a TAKETHIS request and return the completed request/response pair.
    pub async fn takethis_exchange(
        &self,
        message_id: MessageId<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::TakeThis {
            message_id,
            article,
        })
        .await
    }

    /// Send an AUTHINFO USER request and return the owned response frame.
    pub async fn authinfo_user(
        &self,
        value: AuthInfoValue<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::AuthInfo {
            kind: crate::protocol::AuthInfoKind::User,
            value,
        })
        .await
    }

    /// Send an AUTHINFO USER request and return the completed request/response pair.
    pub async fn authinfo_user_exchange(
        &self,
        value: AuthInfoValue<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::AuthInfo {
            kind: crate::protocol::AuthInfoKind::User,
            value,
        })
        .await
    }

    /// Send an AUTHINFO PASS request and return the owned response frame.
    pub async fn authinfo_pass(
        &self,
        value: AuthInfoValue<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::AuthInfo {
            kind: crate::protocol::AuthInfoKind::Pass,
            value,
        })
        .await
    }

    /// Send an AUTHINFO PASS request and return the completed request/response pair.
    pub async fn authinfo_pass_exchange(
        &self,
        value: AuthInfoValue<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::AuthInfo {
            kind: crate::protocol::AuthInfoKind::Pass,
            value,
        })
        .await
    }

    /// Send a STARTTLS request and return the owned response frame.
    pub async fn starttls(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::StartTls).await
    }

    /// Send a STARTTLS request and return the completed request/response pair.
    pub async fn starttls_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::StartTls).await
    }

    /// Send an OVER request and return the owned response frame.
    pub async fn over(
        &self,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Over {
            selector: Some(selector),
        })
        .await
    }

    /// Send an OVER request for the current article and return the owned response frame.
    pub async fn over_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Over { selector: None }).await
    }

    /// Send an OVER request and return the completed request/response pair.
    pub async fn over_exchange(
        &self,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Over {
            selector: Some(selector),
        })
        .await
    }

    /// Send an OVER request for the current article and return the completed request/response pair.
    pub async fn over_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Over { selector: None })
            .await
    }

    /// Send an XOVER request and return the owned response frame.
    pub async fn xover(
        &self,
        selector: ListGroupRange<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Xover {
            selector: Some(selector),
        })
        .await
    }

    /// Send an XOVER request for the current article and return the owned response frame.
    pub async fn xover_current(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Xover { selector: None }).await
    }

    /// Send an XOVER request and return the completed request/response pair.
    pub async fn xover_exchange(
        &self,
        selector: ListGroupRange<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Xover {
            selector: Some(selector),
        })
        .await
    }

    /// Send an XOVER request for the current article and return the completed request/response pair.
    pub async fn xover_current_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Xover { selector: None })
            .await
    }

    /// Send an HDR request and return the owned response frame.
    pub async fn hdr(
        &self,
        header: HeaderName<'static>,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Hdr {
            header,
            selector: Some(selector),
        })
        .await
    }

    /// Send an HDR request for the current article and return the owned response frame.
    pub async fn hdr_current(
        &self,
        header: HeaderName<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Hdr {
            header,
            selector: None,
        })
        .await
    }

    /// Send an HDR request and return the completed request/response pair.
    pub async fn hdr_exchange(
        &self,
        header: HeaderName<'static>,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Hdr {
            header,
            selector: Some(selector),
        })
        .await
    }

    /// Send an HDR request for the current article and return the completed request/response pair.
    pub async fn hdr_current_exchange(
        &self,
        header: HeaderName<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Hdr {
            header,
            selector: None,
        })
        .await
    }

    /// Send an XHDR request and return the owned response frame.
    pub async fn xhdr(
        &self,
        header: HeaderName<'static>,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Xhdr {
            header,
            selector: Some(selector),
        })
        .await
    }

    /// Send an XHDR request for the current article and return the owned response frame.
    pub async fn xhdr_current(
        &self,
        header: HeaderName<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Xhdr {
            header,
            selector: None,
        })
        .await
    }

    /// Send an XHDR request and return the completed request/response pair.
    pub async fn xhdr_exchange(
        &self,
        header: HeaderName<'static>,
        selector: ArticleSelector<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Xhdr {
            header,
            selector: Some(selector),
        })
        .await
    }

    /// Send an XHDR request for the current article and return the completed request/response pair.
    pub async fn xhdr_current_exchange(
        &self,
        header: HeaderName<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Xhdr {
            header,
            selector: None,
        })
        .await
    }

    /// Send a LIST request and return the owned response frame.
    pub async fn list(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::List).await
    }

    /// Send a LIST request and return the completed request/response pair.
    pub async fn list_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::List).await
    }

    /// Send a LIST ACTIVE request and return the owned response frame.
    pub async fn list_active(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_active()).await
    }

    /// Send a LIST ACTIVE request and return the completed request/response pair.
    pub async fn list_active_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_active()).await
    }

    /// Send a LIST ACTIVE [wildmat] request and return the owned response frame.
    pub async fn list_active_wildmat(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::ListVariant {
            kind: crate::protocol::ListKind::Active,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST ACTIVE [wildmat] request and return the completed request/response pair.
    pub async fn list_active_wildmat_exchange(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::ListVariant {
            kind: crate::protocol::ListKind::Active,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST ACTIVE.TIMES request and return the owned response frame.
    pub async fn list_active_times(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_active_times()).await
    }

    /// Send a LIST ACTIVE.TIMES request and return the completed request/response pair.
    pub async fn list_active_times_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_active_times()).await
    }

    /// Send a LIST ACTIVE.TIMES [wildmat] request and return the owned response frame.
    pub async fn list_active_times_wildmat(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::ListVariant {
            kind: crate::protocol::ListKind::ActiveTimes,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST ACTIVE.TIMES [wildmat] request and return the completed request/response pair.
    pub async fn list_active_times_wildmat_exchange(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::ListVariant {
            kind: crate::protocol::ListKind::ActiveTimes,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST NEWSGROUPS request and return the owned response frame.
    pub async fn list_newsgroups(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_newsgroups()).await
    }

    /// Send a LIST NEWSGROUPS request and return the completed request/response pair.
    pub async fn list_newsgroups_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_newsgroups()).await
    }

    /// Send a LIST NEWSGROUPS [wildmat] request and return the owned response frame.
    pub async fn list_newsgroups_wildmat(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::ListVariant {
            kind: crate::protocol::ListKind::Newsgroups,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST NEWSGROUPS [wildmat] request and return the completed request/response pair.
    pub async fn list_newsgroups_wildmat_exchange(
        &self,
        wildmat: Wildmat<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::ListVariant {
            kind: crate::protocol::ListKind::Newsgroups,
            wildmat: Some(wildmat),
        })
        .await
    }

    /// Send a LIST OVERVIEW.FMT request and return the owned response frame.
    pub async fn list_overview_fmt(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_overview_fmt()).await
    }

    /// Send a LIST OVERVIEW.FMT request and return the completed request/response pair.
    pub async fn list_overview_fmt_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_overview_fmt()).await
    }

    /// Send a LIST HEADERS request and return the owned response frame.
    pub async fn list_headers(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_headers()).await
    }

    /// Send a LIST HEADERS request and return the completed request/response pair.
    pub async fn list_headers_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_headers()).await
    }

    /// Send a LIST DISTRIB.PATS request and return the owned response frame.
    pub async fn list_distrib_pats(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::list_distrib_pats()).await
    }

    /// Send a LIST DISTRIB.PATS request and return the completed request/response pair.
    pub async fn list_distrib_pats_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::list_distrib_pats()).await
    }

    /// Send a HELP request and return the owned response frame.
    pub async fn help(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Help).await
    }

    /// Send a HELP request and return the completed request/response pair.
    pub async fn help_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Help).await
    }

    /// Send a CAPABILITIES request and return the owned response frame.
    pub async fn capabilities(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::capabilities()).await
    }

    /// Send a CAPABILITIES request and return the completed request/response pair.
    pub async fn capabilities_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::capabilities()).await
    }

    /// Return the capability list stored for this connection.
    ///
    /// The call sends no command. `None` means no 101 list is stored:
    /// `CAPABILITIES` has not completed, or `AUTHINFO` status 281 or 283,
    /// `MODE READER`, or `STARTTLS` has cleared it. A command that requires a
    /// capability preflight sends `CAPABILITIES` when this list is absent, and
    /// a 101 response replaces it.
    pub async fn capability_state(&self) -> Option<CapabilityList> {
        self.inner.capability_list.lock().await.clone()
    }

    /// Send a DATE request and return the owned response frame.
    pub async fn date(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Date).await
    }

    /// Send a DATE request and return the completed request/response pair.
    pub async fn date_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Date).await
    }

    /// Send a MODE READER request and return the owned response frame.
    pub async fn mode_reader(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::ModeReader).await
    }

    /// Send a MODE READER request and return the completed request/response pair.
    pub async fn mode_reader_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::ModeReader).await
    }

    /// Send a MODE STREAM request and return the owned response frame.
    pub async fn mode_stream(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::ModeStream).await
    }

    /// Send a MODE STREAM request and return the completed request/response pair.
    pub async fn mode_stream_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::ModeStream).await
    }

    /// Send a QUIT request and return the owned response frame.
    pub async fn quit(&self) -> Result<OwnedResponse, ClientError> {
        self.execute(Request::Quit).await
    }

    /// Send a QUIT request and return the completed request/response pair.
    pub async fn quit_exchange(&self) -> Result<OwnedExchange, ClientError> {
        self.execute_exchange(Request::Quit).await
    }

    /// Execute a client request on this connection.
    pub async fn execute(&self, request: Request<'static>) -> Result<OwnedResponse, ClientError> {
        #[cfg(all(feature = "coz", target_os = "linux"))]
        coz::scope!("client.execute");
        self.queue_request(request).await?.receive().await
    }

    pub(crate) async fn queue_request(
        &self,
        request: Request<'static>,
    ) -> Result<PendingResponse, ClientError> {
        let kind = request.kind();
        let response_rx = self
            .enqueue_request(
                request,
                kind == RequestKind::Capabilities,
                request_kind_invalidates_capabilities(kind),
                None,
            )
            .await?;

        Ok(PendingResponse {
            inner: self.inner.clone(),
            response_rx,
        })
    }

    async fn queue_request_unchecked(
        &self,
        request: Request<'static>,
        mark_capabilities_on_success: bool,
        invalidate_capabilities_on_success: bool,
    ) -> Result<PendingResponse, ClientError> {
        let response_rx = self
            .send_request(
                request,
                mark_capabilities_on_success,
                invalidate_capabilities_on_success,
            )
            .await?;

        Ok(PendingResponse {
            inner: self.inner.clone(),
            response_rx,
        })
    }

    pub(crate) async fn queue_request_exchange(
        &self,
        request: Request<'static>,
    ) -> Result<PendingExchange, ClientError> {
        let kind = request.kind();
        if kind != RequestKind::Capabilities {
            self.ensure_capabilities_negotiated(kind).await?;
        }

        self.queue_request_exchange_unchecked(
            request,
            kind == RequestKind::Capabilities,
            request_kind_invalidates_capabilities(kind),
        )
        .await
    }

    async fn queue_request_exchange_unchecked(
        &self,
        request: Request<'static>,
        mark_capabilities_on_success: bool,
        invalidate_capabilities_on_success: bool,
    ) -> Result<PendingExchange, ClientError> {
        let response_rx = self
            .enqueue_request(
                request,
                mark_capabilities_on_success,
                invalidate_capabilities_on_success,
                None,
            )
            .await?;

        Ok(PendingExchange {
            inner: self.inner.clone(),
            response_rx,
        })
    }

    async fn queue_continuation(
        &self,
        request: Request<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<PendingResponse, ClientError> {
        let kind = request.kind();
        let response_rx = self
            .enqueue_request(
                request,
                false,
                request_kind_invalidates_capabilities(kind),
                Some(article.as_bytes().to_vec()),
            )
            .await?;
        Ok(PendingResponse {
            inner: self.inner.clone(),
            response_rx,
        })
    }

    async fn queue_continuation_exchange(
        &self,
        request: Request<'static>,
        article: ArticleTransfer<'static>,
    ) -> Result<PendingExchange, ClientError> {
        let kind = request.kind();
        let response_rx = self
            .enqueue_request(
                request,
                false,
                request_kind_invalidates_capabilities(kind),
                Some(article.as_bytes().to_vec()),
            )
            .await?;
        Ok(PendingExchange {
            inner: self.inner.clone(),
            response_rx,
        })
    }

    async fn enqueue_request(
        &self,
        request: Request<'static>,
        mark_capabilities_on_success: bool,
        invalidate_capabilities_on_success: bool,
        article: Option<Vec<u8>>,
    ) -> Result<oneshot::Receiver<Result<CompletedRequest, SharedEngineError>>, ClientError> {
        loop {
            let barrier_guard = self.inner.send_barrier.clone().lock_owned().await;
            if self.inner.gate.closed.load(Ordering::Acquire) {
                return Err(ClientError::ConnectionClosed);
            }
            // The list can be cleared while this task waits for the barrier.
            // Recheck after the lock, and drop it before probing: the probe
            // takes the same mutex.
            if request_kind_requires_capabilities(request.kind())
                && self.inner.capability_list.lock().await.is_none()
            {
                drop(barrier_guard);
                self.ensure_capabilities_negotiated(request.kind()).await?;
                continue;
            }
            return self
                .send_request_with_barrier(
                    request,
                    mark_capabilities_on_success,
                    invalidate_capabilities_on_success,
                    barrier_guard,
                    article,
                )
                .await;
        }
    }

    async fn send_request(
        &self,
        request: Request<'static>,
        mark_capabilities_on_success: bool,
        invalidate_capabilities_on_success: bool,
    ) -> Result<oneshot::Receiver<Result<CompletedRequest, SharedEngineError>>, ClientError> {
        let barrier_guard = self.inner.send_barrier.clone().lock_owned().await;
        if self.inner.gate.closed.load(Ordering::Acquire) {
            return Err(ClientError::ConnectionClosed);
        }
        self.send_request_with_barrier(
            request,
            mark_capabilities_on_success,
            invalidate_capabilities_on_success,
            barrier_guard,
            None,
        )
        .await
    }

    async fn send_request_with_barrier(
        &self,
        request: Request<'static>,
        mark_capabilities_on_success: bool,
        invalidate_capabilities_on_success: bool,
        barrier_guard: OwnedMutexGuard<()>,
        article: Option<Vec<u8>>,
    ) -> Result<oneshot::Receiver<Result<CompletedRequest, SharedEngineError>>, ClientError> {
        let hold_pipeline = request_kind_requires_barrier(request.kind());
        let (retained_barrier_guard, enqueue_barrier_guard) = if hold_pipeline {
            (Some(barrier_guard), None)
        } else {
            (None, Some(barrier_guard))
        };
        let continuation = article.map(|article| {
            let (proceed_tx, proceed_rx) = oneshot::channel();
            ArticleContinuation {
                article,
                proceed_tx,
                proceed_rx,
            }
        });

        let (response_tx, response_rx) = oneshot::channel();
        let send_result = self
            .inner
            .request_tx
            .send(QueuedRequest {
                request,
                response_tx,
                barrier_guard: retained_barrier_guard,
                mark_capabilities_on_success,
                invalidate_capabilities_on_success,
                continuation,
            })
            .await;
        drop(enqueue_barrier_guard);
        send_result.map_err(|_| ClientError::ConnectionClosed)?;
        Ok(response_rx)
    }

    /// Execute a client request and return the completed request/response pair.
    pub async fn execute_exchange(
        &self,
        request: Request<'static>,
    ) -> Result<OwnedExchange, ClientError> {
        #[cfg(all(feature = "coz", target_os = "linux"))]
        coz::scope!("client.execute_exchange");
        self.queue_request_exchange(request).await?.receive().await
    }

    /// Send `CAPABILITIES` when `request_kind` needs a stored list and this connection has none.
    ///
    /// Status 101 stores the parsed list. Any other status returns
    /// [`ClientError::CapabilitiesUnavailable`] and leaves the stored list unchanged.
    async fn ensure_capabilities_negotiated(
        &self,
        request_kind: RequestKind,
    ) -> Result<(), ClientError> {
        if !request_kind_requires_capabilities(request_kind) {
            return Ok(());
        }

        let _probe_guard = self.inner.capabilities_probe.lock().await;
        if self.inner.capability_list.lock().await.is_some() {
            return Ok(());
        }

        let pending = self
            .queue_request_unchecked(Request::capabilities(), false, false)
            .await?;
        let response = pending.receive().await?;
        if response.status().as_u16() != 101 {
            return Err(ClientError::CapabilitiesUnavailable);
        }
        Ok(())
    }
}

fn request_kind_requires_capabilities(kind: RequestKind) -> bool {
    matches!(
        kind,
        RequestKind::Post
            | RequestKind::Ihave
            | RequestKind::Check
            | RequestKind::TakeThis
            | RequestKind::AuthInfoUser
            | RequestKind::AuthInfoPass
            | RequestKind::StartTls
            | RequestKind::Over
            | RequestKind::Xover
            | RequestKind::Hdr
            | RequestKind::Xhdr
            | RequestKind::NewGroups
            | RequestKind::NewNews
    )
}

fn request_kind_invalidates_capabilities(kind: RequestKind) -> bool {
    matches!(
        kind,
        RequestKind::AuthInfoUser
            | RequestKind::AuthInfoPass
            | RequestKind::AuthInfo
            | RequestKind::ModeReader
            | RequestKind::StartTls
    )
}

fn request_kind_requires_barrier(kind: RequestKind) -> bool {
    !kind.coordination().allows_following_pipeline()
}

fn response_invalidates_capabilities(kind: RequestKind, status: StatusCode) -> bool {
    if !request_kind_invalidates_capabilities(kind) {
        return false;
    }

    match kind {
        RequestKind::AuthInfoUser | RequestKind::AuthInfoPass | RequestKind::AuthInfo => {
            matches!(status.as_u16(), 281 | 283)
        }
        _ => true,
    }
}

impl Drop for ConnectionHandle {
    fn drop(&mut self) {
        self.writer_task.abort();
        self.reader_task.abort();
    }
}

#[derive(Debug)]
struct ConnectionHandle {
    request_tx: mpsc::Sender<QueuedRequest>,
    poisoned: Arc<Mutex<Option<SharedEngineError>>>,
    capability_list: Arc<Mutex<Option<CapabilityList>>>,
    capabilities_probe: Arc<Mutex<()>>,
    send_barrier: Arc<Mutex<()>>,
    gate: Arc<PipelineGate>,
    writer_task: JoinHandle<()>,
    reader_task: JoinHandle<()>,
}

#[derive(Debug)]
struct PipelineGate {
    inflight: AtomicUsize,
    idle: Notify,
    closed: AtomicBool,
}

impl PipelineGate {
    fn new() -> Self {
        Self {
            inflight: AtomicUsize::new(0),
            idle: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    async fn wait_until_idle(&self) {
        loop {
            let notified = self.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inflight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    fn begin_inflight(&self) {
        self.inflight.fetch_add(1, Ordering::AcqRel);
    }

    fn end_inflight(&self) {
        let remaining = self.inflight.fetch_sub(1, Ordering::AcqRel);
        if remaining == 1 {
            self.idle.notify_one();
        }
    }
}

/// Owned request/response pair for the client connection surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedExchange {
    request: Request<'static>,
    response: OwnedResponse,
}

impl OwnedExchange {
    /// Original client request.
    #[must_use]
    pub const fn request(&self) -> &Request<'static> {
        &self.request
    }

    /// Completed owned response.
    #[must_use]
    pub const fn response(&self) -> &OwnedResponse {
        &self.response
    }

    /// Consume the exchange into its original request and completed response.
    #[must_use]
    pub fn into_parts(self) -> (Request<'static>, OwnedResponse) {
        (self.request, self.response)
    }
}

/// Owned request/article-response pair for the high-level client surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedArticleExchange {
    request: Request<'static>,
    article: OwnedArticle,
}

impl OwnedArticleExchange {
    /// Original client request.
    #[must_use]
    pub const fn request(&self) -> &Request<'static> {
        &self.request
    }

    /// Completed client article-style response.
    #[must_use]
    pub const fn article(&self) -> &OwnedArticle {
        &self.article
    }

    /// Consume the exchange into its original request and client article-style response.
    #[must_use]
    pub fn into_parts(self) -> (Request<'static>, OwnedArticle) {
        (self.request, self.article)
    }
}

impl TryFrom<OwnedExchange> for OwnedArticleExchange {
    type Error = ClientError;

    fn try_from(exchange: OwnedExchange) -> Result<Self, Self::Error> {
        let article = OwnedArticle::try_from(exchange.response)?;
        Ok(Self {
            request: exchange.request,
            article,
        })
    }
}

/// Errors from the client prototype.
#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    UnexpectedEof,
    InvalidStatusLine,
    InvalidMessageId,
    MissingMessageId,
    InvalidGroupName,
    MissingGroupName,
    InvalidWildmat,
    MissingWildmat,
    InvalidDate,
    MissingDate,
    InvalidTime,
    MissingTime,
    InvalidAuthInfoValue,
    MissingAuthInfoValue,
    MissingArticleBody,
    InvalidHeaderName,
    MissingHeaderName,
    InvalidArticleSelector,
    MissingArticleSelector,
    InvalidListGroupRange,
    InvalidCapabilityKeyword,
    ConflictingArguments,
    InvalidSession { line: usize },
    CapabilitiesUnavailable,
    ConnectionClosed,
    UnexpectedArticleResponse { response: OwnedResponse },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "{err}"),
            Self::UnexpectedEof => write!(f, "server closed before completing response"),
            Self::InvalidStatusLine => write!(f, "invalid NNTP status line"),
            Self::InvalidMessageId => write!(f, "invalid message-id"),
            Self::MissingMessageId => write!(f, "message-id is required for this request"),
            Self::InvalidGroupName => write!(f, "invalid group name"),
            Self::MissingGroupName => write!(f, "group is required for this request"),
            Self::InvalidWildmat => write!(f, "invalid wildmat"),
            Self::MissingWildmat => write!(f, "wildmat is required for this request"),
            Self::InvalidDate => write!(f, "invalid NNTP date"),
            Self::MissingDate => write!(f, "date is required for this request"),
            Self::InvalidTime => write!(f, "invalid NNTP time"),
            Self::MissingTime => write!(f, "time is required for this request"),
            Self::InvalidAuthInfoValue => write!(f, "invalid authinfo value"),
            Self::MissingAuthInfoValue => write!(f, "authinfo value is required for this request"),
            Self::MissingArticleBody => write!(f, "article body is required for this request"),
            Self::InvalidHeaderName => write!(f, "invalid header name"),
            Self::MissingHeaderName => write!(f, "header is required for this request"),
            Self::InvalidArticleSelector => write!(f, "invalid article selector"),
            Self::MissingArticleSelector => {
                write!(f, "article selector is required for this request")
            }
            Self::InvalidListGroupRange => write!(f, "invalid LISTGROUP range"),
            Self::InvalidCapabilityKeyword => write!(f, "invalid capability keyword"),
            Self::ConflictingArguments => write!(f, "conflicting arguments"),
            Self::InvalidSession { line: 0 } => write!(f, "session file has no commands"),
            Self::InvalidSession { line } => {
                write!(f, "invalid session command on line {line}")
            }
            Self::CapabilitiesUnavailable => {
                write!(f, "CAPABILITIES did not return a capability list")
            }
            Self::ConnectionClosed => write!(f, "connection engine closed"),
            Self::UnexpectedArticleResponse { response } => write!(
                f,
                "unexpected article response status {}",
                response.status().as_u16()
            ),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<SharedEngineError> for ClientError {
    fn from(value: SharedEngineError) -> Self {
        match value {
            SharedEngineError::UnexpectedEof => Self::UnexpectedEof,
            SharedEngineError::InvalidStatusLine => Self::InvalidStatusLine,
            SharedEngineError::CapabilitiesUnavailable => Self::CapabilitiesUnavailable,
            SharedEngineError::ConnectionClosed => Self::ConnectionClosed,
            SharedEngineError::Io { kind, message } => Self::Io(io::Error::new(kind, message)),
        }
    }
}

impl From<crate::protocol::InvalidHeaderQuery> for ClientError {
    fn from(value: crate::protocol::InvalidHeaderQuery) -> Self {
        match value {
            crate::protocol::InvalidHeaderQuery::Header(_) => Self::InvalidHeaderName,
            crate::protocol::InvalidHeaderQuery::Selector(_) => Self::InvalidArticleSelector,
        }
    }
}

impl From<crate::protocol::InvalidDiscoveryArguments> for ClientError {
    fn from(value: crate::protocol::InvalidDiscoveryArguments) -> Self {
        match value {
            crate::protocol::InvalidDiscoveryArguments::Wildmat(_) => Self::InvalidWildmat,
            crate::protocol::InvalidDiscoveryArguments::Date(_) => Self::InvalidDate,
            crate::protocol::InvalidDiscoveryArguments::Time(_) => Self::InvalidTime,
        }
    }
}

impl From<crate::protocol::InvalidAuthInfoValue> for ClientError {
    fn from(_: crate::protocol::InvalidAuthInfoValue) -> Self {
        Self::InvalidAuthInfoValue
    }
}

impl From<crate::protocol::InvalidListGroupRange> for ClientError {
    fn from(_: crate::protocol::InvalidListGroupRange) -> Self {
        Self::InvalidListGroupRange
    }
}

impl From<crate::protocol::InvalidListGroupRangeOrGroupName> for ClientError {
    fn from(value: crate::protocol::InvalidListGroupRangeOrGroupName) -> Self {
        match value {
            crate::protocol::InvalidListGroupRangeOrGroupName::Range(_) => {
                Self::InvalidListGroupRange
            }
            crate::protocol::InvalidListGroupRangeOrGroupName::GroupName(_) => {
                Self::InvalidGroupName
            }
        }
    }
}

/// Construct an owned response through the production extraction boundary.
#[doc(hidden)]
pub fn bench_owned_response_from_bytes(
    kind: RequestKind,
    bytes: &[u8],
) -> Result<OwnedResponse, ClientError> {
    response_receiver::owned_from_bytes(kind, bytes)
}

/// Measure the article transformation performed by the typed accessor after
/// response-frame validation has already completed.
#[doc(hidden)]
pub fn bench_owned_article_accessor_parse(article: &OwnedArticle) -> Result<usize, ClientError> {
    let parsed = article
        .article()
        .map_err(|_| ClientError::InvalidStatusLine)?;
    Ok(parsed
        .body
        .as_ref()
        .map_or(0, |body| body.len())
        .saturating_add(parsed.message_id.as_str().len()))
}

/// Measure frame validation plus the two later article parses without copying
/// the input into an owned response. This is the allocation-producing baseline
/// for the full public-client parse sequence.
#[doc(hidden)]
pub fn bench_article_validation_and_two_parses(
    kind: RequestKind,
    bytes: &[u8],
) -> Result<usize, ClientError> {
    let ResponseFrameParse::Complete(frame) = ResponseFrame::parse(kind, bytes) else {
        return Err(ClientError::UnexpectedEof);
    };
    let first = Article::parse_framed_response(frame).map_err(|_| ClientError::UnexpectedEof)?;
    let second = Article::parse_framed_response(frame).map_err(|_| ClientError::UnexpectedEof)?;
    Ok(first
        .body
        .as_ref()
        .map_or(0, |body| body.len())
        .saturating_add(second.message_id.as_str().len()))
}

/// Measure frame validation followed by one on-demand article transformation.
#[doc(hidden)]
pub fn bench_article_validation_and_materialization(
    kind: RequestKind,
    bytes: &[u8],
) -> Result<usize, ClientError> {
    let ResponseFrameParse::Complete(frame) = ResponseFrame::parse(kind, bytes) else {
        return Err(ClientError::UnexpectedEof);
    };
    let ValidatedResponseContent::Article(validated) = frame.content_validation() else {
        return Err(ClientError::UnexpectedEof);
    };
    let parsed = validated.materialize();
    Ok(parsed
        .body
        .as_ref()
        .map_or(0, |body| body.len())
        .saturating_add(parsed.message_id.as_str().len()))
}

/// Run the production framing, freeze, and validation sequence against a
/// fragmented response.
#[doc(hidden)]
pub fn bench_public_response_decode_chunks(
    kind: RequestKind,
    response: &[u8],
    chunk_bytes: usize,
) -> Result<(StatusCode, usize), ClientError> {
    response_receiver::benchmark_receive(kind, response, chunk_bytes)
}

/// Measure the production buffered receiver with an asynchronous in-memory
/// reader. The response bytes are borrowed by the reader, so fixture creation
/// stays outside the timed receive operation.
#[doc(hidden)]
pub async fn bench_public_response_receive(
    kind: RequestKind,
    response: &[u8],
    chunk_bytes: usize,
) -> Result<(StatusCode, usize), ClientError> {
    response_receiver::benchmark_receive_async(kind, response, chunk_bytes).await
}

/// Measure two production receives over a packed input buffer, including the
/// receiver's retained-suffix transition between responses.
#[doc(hidden)]
pub async fn bench_public_packed_response_receive(
    first_kind: RequestKind,
    second_kind: RequestKind,
    response: &[u8],
    chunk_bytes: usize,
) -> Result<(StatusCode, StatusCode, usize), ClientError> {
    response_receiver::benchmark_receive_packed_async(
        first_kind,
        second_kind,
        response,
        chunk_bytes,
    )
    .await
}

/// Run the pre-incremental whole-pending-buffer decoder as a benchmark control.
#[doc(hidden)]
pub fn bench_public_response_decode_chunks_stateless(
    kind: RequestKind,
    response: &[u8],
    chunk_bytes: usize,
) -> Result<(StatusCode, usize), ClientError> {
    let chunk_bytes = chunk_bytes.max(1);
    let mut pending = BytesMut::with_capacity(response.len());
    let mut offset = 0;

    while offset < response.len() {
        let end = (offset + chunk_bytes).min(response.len());
        pending.extend_from_slice(&response[offset..end]);
        offset = end;

        match ResponseFrame::parse(kind, &pending) {
            ResponseFrameParse::Complete(frame) => {
                return Ok((frame.status(), frame.consumed()));
            }
            ResponseFrameParse::NeedMore => {}
            ResponseFrameParse::Invalid => return Err(ClientError::InvalidStatusLine),
        }
    }

    Err(ClientError::UnexpectedEof)
}

/// Measure one owned-client receive into a caller-controlled buffer state.
#[doc(hidden)]
pub async fn bench_pending_read_capacity(
    source: &[u8],
    initial_len: usize,
    initial_capacity: usize,
    read_chunk_bytes: usize,
) -> io::Result<(usize, usize)> {
    let mut reader = io::Cursor::new(source);
    let mut pending = BytesMut::with_capacity(initial_capacity);
    pending.resize(initial_len, 0);
    let read = read_into_pending_bytes(&mut reader, &mut pending, read_chunk_bytes).await?;
    Ok((read, pending.capacity()))
}

#[derive(Debug)]
struct ArticleContinuation {
    article: Vec<u8>,
    proceed_tx: oneshot::Sender<bool>,
    proceed_rx: oneshot::Receiver<bool>,
}

#[derive(Debug)]
struct QueuedRequest {
    request: Request<'static>,
    response_tx: oneshot::Sender<Result<CompletedRequest, SharedEngineError>>,
    barrier_guard: Option<OwnedMutexGuard<()>>,
    mark_capabilities_on_success: bool,
    invalidate_capabilities_on_success: bool,
    continuation: Option<ArticleContinuation>,
}

#[derive(Debug)]
pub(crate) struct PendingResponse {
    inner: Arc<ConnectionHandle>,
    response_rx: oneshot::Receiver<Result<CompletedRequest, SharedEngineError>>,
}

impl PendingResponse {
    pub(crate) async fn receive(self) -> Result<OwnedResponse, ClientError> {
        let response = match self.response_rx.await {
            Ok(response) => response,
            Err(_) => {
                return Err(self
                    .inner
                    .poisoned
                    .lock()
                    .await
                    .clone()
                    .map(ClientError::from)
                    .unwrap_or(ClientError::ConnectionClosed));
            }
        };

        let completed = response.map_err(ClientError::from)?;
        match completed.response {
            CompletedResponse::Owned(response) => Ok(response),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PendingExchange {
    inner: Arc<ConnectionHandle>,
    response_rx: oneshot::Receiver<Result<CompletedRequest, SharedEngineError>>,
}

impl PendingExchange {
    pub(crate) async fn receive(self) -> Result<OwnedExchange, ClientError> {
        let response = match self.response_rx.await {
            Ok(response) => response,
            Err(_) => {
                return Err(self
                    .inner
                    .poisoned
                    .lock()
                    .await
                    .clone()
                    .map(ClientError::from)
                    .unwrap_or(ClientError::ConnectionClosed));
            }
        };

        let completed = response.map_err(ClientError::from)?;
        match completed.response {
            CompletedResponse::Owned(response) => Ok(OwnedExchange {
                request: completed.request,
                response,
            }),
        }
    }
}

fn store_capability_transition(
    capability_list: &mut Option<CapabilityList>,
    request_kind: RequestKind,
    response: &OwnedResponse,
    mark_capabilities_on_success: bool,
    invalidate_capabilities_on_success: bool,
) -> Result<(), ClientError> {
    if request_kind == RequestKind::Capabilities && response.status().as_u16() == 101 {
        let Some(list) = CapabilityList::parse(response.content()) else {
            return Err(ClientError::CapabilitiesUnavailable);
        };
        *capability_list = Some(list);
    } else if mark_capabilities_on_success {
        return Err(ClientError::CapabilitiesUnavailable);
    }

    if invalidate_capabilities_on_success
        && response_invalidates_capabilities(request_kind, response.status())
    {
        *capability_list = None;
    }
    Ok(())
}

#[derive(Debug)]
enum CompletedResponse {
    Owned(OwnedResponse),
}

#[derive(Debug)]
struct CompletedRequest {
    request: Request<'static>,
    response: CompletedResponse,
}

#[derive(Debug)]
struct InFlightRequest {
    request: Request<'static>,
    kind: RequestKind,
    response_tx: oneshot::Sender<Result<CompletedRequest, SharedEngineError>>,
    barrier_guard: Option<OwnedMutexGuard<()>>,
    mark_capabilities_on_success: bool,
    invalidate_capabilities_on_success: bool,
    proceed_tx: Option<oneshot::Sender<bool>>,
}

#[derive(Debug, Clone)]
enum SharedEngineError {
    Io {
        kind: io::ErrorKind,
        message: String,
    },
    UnexpectedEof,
    InvalidStatusLine,
    CapabilitiesUnavailable,
    ConnectionClosed,
}

async fn run_writer_task<W>(
    mut writer: W,
    mut request_rx: mpsc::Receiver<QueuedRequest>,
    inflight_tx: mpsc::Sender<InFlightRequest>,
    poisoned: Arc<Mutex<Option<SharedEngineError>>>,
    gate: Arc<PipelineGate>,
) where
    W: AsyncWrite + Unpin,
{
    // One TCP send for a run of small pipelined commands. Each writev otherwise
    // transmits its own loopback segment.
    let mut encode_buf = Vec::with_capacity(1024);
    let mut batch = Vec::with_capacity(8);
    let mut held = None;
    loop {
        // A held command is exclusive or large. Waiting here for another command
        // cannot succeed: the following command is not queued until this one
        // finishes.
        let first = match held.take() {
            Some(queued) => queued,
            None => {
                let Some(queued) = request_rx.recv().await else {
                    break;
                };
                queued
            }
        };
        let first_is_exclusive = first
            .request
            .kind()
            .coordination()
            .requires_exclusive_connection();
        let first_is_large = request_has_large_payload(&first.request);
        if first_is_exclusive {
            gate.wait_until_idle().await;
        }
        batch.push(first);
        if !first_is_exclusive && !first_is_large {
            while batch.len() < 64 {
                match request_rx.try_recv() {
                    Ok(next)
                        if next
                            .request
                            .kind()
                            .coordination()
                            .requires_exclusive_connection()
                            || request_has_large_payload(&next.request) =>
                    {
                        held = Some(next);
                        break;
                    }
                    Ok(next) => batch.push(next),
                    Err(_) => break,
                }
            }
        }

        let write_result = if batch.len() == 1 {
            write_request_wire(&mut writer, &batch[0].request).await
        } else {
            write_requests_buffered(&mut writer, &batch, &mut encode_buf).await
        };
        if let Err(err) = write_result {
            let error = SharedEngineError::Io {
                kind: err.kind(),
                message: err.to_string(),
            };
            for queued in batch.drain(..) {
                let _ = queued.response_tx.send(Err(error.clone()));
            }
            if let Some(queued) = held.take() {
                let _ = queued.response_tx.send(Err(error.clone()));
            }
            poison_writer_engine(&poisoned, &mut request_rx, error).await;
            return;
        }

        let mut pending = std::mem::take(&mut batch).into_iter();
        while let Some(queued) = pending.next() {
            let kind = queued.request.kind();
            let QueuedRequest {
                request,
                response_tx,
                barrier_guard,
                mark_capabilities_on_success,
                invalidate_capabilities_on_success,
                continuation,
            } = queued;
            let (article, proceed_tx, proceed_rx) = match continuation {
                Some(continuation) => (
                    Some(continuation.article),
                    Some(continuation.proceed_tx),
                    Some(continuation.proceed_rx),
                ),
                None => (None, None, None),
            };
            let inflight = InFlightRequest {
                request,
                kind,
                response_tx,
                barrier_guard,
                mark_capabilities_on_success,
                invalidate_capabilities_on_success,
                proceed_tx,
            };
            gate.begin_inflight();
            if let Err(err) = inflight_tx.send(inflight).await {
                gate.end_inflight();
                let error = SharedEngineError::ConnectionClosed;
                let _ = err.0.response_tx.send(Err(error.clone()));
                for queued in pending {
                    let _ = queued.response_tx.send(Err(error.clone()));
                }
                if let Some(queued) = held.take() {
                    let _ = queued.response_tx.send(Err(error.clone()));
                }
                poison_writer_engine(&poisoned, &mut request_rx, error).await;
                return;
            }
            if let Some(proceed_rx) = proceed_rx {
                let proceed = proceed_rx.await.unwrap_or(false);
                if proceed
                    && let Err(err) = write_dot_stuffed_article(
                        &mut writer,
                        article.as_deref().unwrap_or_default(),
                    )
                    .await
                {
                    let error = SharedEngineError::Io {
                        kind: err.kind(),
                        message: err.to_string(),
                    };
                    for queued in pending {
                        let _ = queued.response_tx.send(Err(error.clone()));
                    }
                    if let Some(queued) = held.take() {
                        let _ = queued.response_tx.send(Err(error.clone()));
                    }
                    poison_writer_engine(&poisoned, &mut request_rx, error).await;
                    return;
                }
            }
        }
        batch.reserve(8);
    }
}

fn request_has_large_payload(request: &Request<'static>) -> bool {
    const LARGE_PAYLOAD_BYTES: usize = 8 * 1024;
    match request {
        Request::TakeThis { article, .. } => article.as_bytes().len() > LARGE_PAYLOAD_BYTES,
        _ => false,
    }
}

async fn write_requests_buffered<W>(
    writer: &mut W,
    batch: &[QueuedRequest],
    encode_buf: &mut Vec<u8>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    encode_buf.clear();
    {
        let mut sink = VecSink { buf: encode_buf };
        for queued in batch {
            write_request_wire(&mut sink, &queued.request).await?;
        }
    }
    writer.write_all(encode_buf).await
}

struct VecSink<'a> {
    buf: &'a mut Vec<u8>,
}

impl AsyncWrite for VecSink<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) async fn write_request_wire<W>(
    writer: &mut W,
    request: &Request<'static>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match request {
        Request::Article { article_ref } => {
            write_article_ref_request_wire(writer, b"ARTICLE", article_ref).await
        }
        Request::Body { article_ref } => {
            write_article_ref_request_wire(writer, b"BODY", article_ref).await
        }
        Request::Head { article_ref } => {
            write_article_ref_request_wire(writer, b"HEAD", article_ref).await
        }
        Request::Stat { article_ref } => {
            write_article_ref_request_wire(writer, b"STAT", article_ref).await
        }
        Request::ListVariant { kind, wildmat } => {
            write_list_request_wire(writer, *kind, wildmat.as_ref()).await
        }
        Request::Group { group } => {
            write_one_arg_request_wire(writer, b"GROUP ", group.as_str()).await
        }
        Request::ListGroup { group, range } => {
            write_listgroup_request_wire(writer, group.as_ref(), range.as_ref()).await
        }
        Request::Last => write_simple_request_wire(writer, b"LAST").await,
        Request::Next => write_simple_request_wire(writer, b"NEXT").await,
        Request::Over { selector } => {
            write_optional_arg_request_wire(
                writer,
                b"OVER",
                selector.as_ref().map(ArticleSelector::as_str),
            )
            .await
        }
        Request::Xover { selector } => {
            write_optional_arg_request_wire(
                writer,
                b"XOVER",
                selector.as_ref().map(ListGroupRange::as_str),
            )
            .await
        }
        Request::Hdr { header, selector } => {
            write_header_query_request_wire(writer, b"HDR", header.as_str(), selector.as_ref())
                .await
        }
        Request::Xhdr { header, selector } => {
            write_header_query_request_wire(writer, b"XHDR", header.as_str(), selector.as_ref())
                .await
        }
        Request::NewGroups { date, time, gmt } => {
            write_datetime_request_wire(writer, b"NEWGROUPS ", date.as_str(), time.as_str(), *gmt)
                .await
        }
        Request::NewNews {
            wildmat,
            date,
            time,
            gmt,
        } => {
            write_newnews_request_wire(writer, wildmat.as_str(), date.as_str(), time.as_str(), *gmt)
                .await
        }
        Request::Post => write_simple_request_wire(writer, b"POST").await,
        Request::Ihave { message_id } => {
            write_message_id_request_wire(writer, b"IHAVE ", message_id).await
        }
        Request::Check { message_id } => {
            write_message_id_request_wire(writer, b"CHECK ", message_id).await
        }
        Request::TakeThis {
            message_id,
            article,
        } => write_takethis_request_wire(writer, message_id, article).await,
        Request::AuthInfo { kind, value } => {
            write_authinfo_request_wire(writer, *kind, value.as_bytes()).await
        }
        Request::StartTls => write_simple_request_wire(writer, b"STARTTLS").await,
        Request::List => write_simple_request_wire(writer, b"LIST").await,
        Request::Help => write_simple_request_wire(writer, b"HELP").await,
        Request::Capabilities { keyword: None } => {
            write_simple_request_wire(writer, b"CAPABILITIES").await
        }
        Request::Capabilities {
            keyword: Some(keyword),
        } => write_one_arg_request_wire(writer, b"CAPABILITIES ", keyword).await,
        Request::Date => write_simple_request_wire(writer, b"DATE").await,
        Request::ModeReader => write_simple_request_wire(writer, b"MODE READER").await,
        Request::ModeStream => write_simple_request_wire(writer, b"MODE STREAM").await,
        Request::Quit => write_simple_request_wire(writer, b"QUIT").await,
    }
}

#[doc(hidden)]
pub async fn bench_write_request_wire_to_sink(request: &Request<'static>) -> io::Result<()> {
    let mut writer = tokio::io::sink();
    write_request_wire(&mut writer, request).await
}

async fn write_article_ref_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    article_ref: &ArticleRef<'_>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match article_ref {
        ArticleRef::Current => {
            write_slices(writer, &mut [IoSlice::new(verb), IoSlice::new(crate::CRLF)]).await
        }
        ArticleRef::Number(number) => {
            let mut number_buf = arrayvec::ArrayString::<20>::new();
            write!(&mut number_buf, "{number}").map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid article number")
            })?;
            write_slices(
                writer,
                &mut [
                    IoSlice::new(verb),
                    IoSlice::new(b" "),
                    IoSlice::new(number_buf.as_bytes()),
                    IoSlice::new(crate::CRLF),
                ],
            )
            .await
        }
        ArticleRef::MessageId(message_id) => {
            write_slices(
                writer,
                &mut [
                    IoSlice::new(verb),
                    IoSlice::new(b" "),
                    IoSlice::new(message_id.as_str().as_bytes()),
                    IoSlice::new(crate::CRLF),
                ],
            )
            .await
        }
    }
}

async fn write_message_id_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    message_id: &MessageId<'_>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_slices(
        writer,
        &mut [
            IoSlice::new(verb),
            IoSlice::new(message_id.as_str().as_bytes()),
            IoSlice::new(crate::CRLF),
        ],
    )
    .await
}

async fn write_one_arg_request_wire<W>(writer: &mut W, verb: &[u8], arg: &str) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_slices(
        writer,
        &mut [
            IoSlice::new(verb),
            IoSlice::new(arg.as_bytes()),
            IoSlice::new(crate::CRLF),
        ],
    )
    .await
}

async fn write_optional_arg_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    arg: Option<&str>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if let Some(arg) = arg {
        write_slices(
            writer,
            &mut [
                IoSlice::new(verb),
                IoSlice::new(b" "),
                IoSlice::new(arg.as_bytes()),
                IoSlice::new(crate::CRLF),
            ],
        )
        .await
    } else {
        write_simple_request_wire(writer, verb).await
    }
}

async fn write_two_arg_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    left: &str,
    right: &str,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_slices(
        writer,
        &mut [
            IoSlice::new(verb),
            IoSlice::new(left.as_bytes()),
            IoSlice::new(b" "),
            IoSlice::new(right.as_bytes()),
            IoSlice::new(crate::CRLF),
        ],
    )
    .await
}

async fn write_header_query_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    header: &str,
    selector: Option<&ArticleSelector<'_>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if let Some(selector) = selector {
        write_slices(
            writer,
            &mut [
                IoSlice::new(verb),
                IoSlice::new(b" "),
                IoSlice::new(header.as_bytes()),
                IoSlice::new(b" "),
                IoSlice::new(selector.as_str().as_bytes()),
                IoSlice::new(crate::CRLF),
            ],
        )
        .await
    } else {
        write_slices(
            writer,
            &mut [
                IoSlice::new(verb),
                IoSlice::new(b" "),
                IoSlice::new(header.as_bytes()),
                IoSlice::new(crate::CRLF),
            ],
        )
        .await
    }
}

async fn write_listgroup_request_wire<W>(
    writer: &mut W,
    group: Option<&GroupName<'_>>,
    range: Option<&ListGroupRange<'_>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match (group, range) {
        (None, None) => write_simple_request_wire(writer, b"LISTGROUP").await,
        (Some(group), None) => {
            write_one_arg_request_wire(writer, b"LISTGROUP ", group.as_str()).await
        }
        (None, Some(_)) => write_simple_request_wire(writer, b"LISTGROUP").await,
        (Some(group), Some(range)) => {
            write_two_arg_request_wire(writer, b"LISTGROUP ", group.as_str(), range.as_str()).await
        }
    }
}

async fn write_datetime_request_wire<W>(
    writer: &mut W,
    verb: &[u8],
    date: &str,
    time: &str,
    gmt: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let suffix = if gmt {
        b" GMT\r\n".as_slice()
    } else {
        crate::CRLF
    };
    write_slices(
        writer,
        &mut [
            IoSlice::new(verb),
            IoSlice::new(date.as_bytes()),
            IoSlice::new(b" "),
            IoSlice::new(time.as_bytes()),
            IoSlice::new(suffix),
        ],
    )
    .await
}

async fn write_newnews_request_wire<W>(
    writer: &mut W,
    wildmat: &str,
    date: &str,
    time: &str,
    gmt: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let suffix = if gmt {
        b" GMT\r\n".as_slice()
    } else {
        crate::CRLF
    };
    write_slices(
        writer,
        &mut [
            IoSlice::new(b"NEWNEWS "),
            IoSlice::new(wildmat.as_bytes()),
            IoSlice::new(b" "),
            IoSlice::new(date.as_bytes()),
            IoSlice::new(b" "),
            IoSlice::new(time.as_bytes()),
            IoSlice::new(suffix),
        ],
    )
    .await
}

async fn write_list_request_wire<W>(
    writer: &mut W,
    kind: ListKind,
    wildmat: Option<&Wildmat<'_>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match wildmat {
        Some(wildmat) => {
            write_slices(
                writer,
                &mut [
                    IoSlice::new(b"LIST "),
                    IoSlice::new(kind.as_wire()),
                    IoSlice::new(b" "),
                    IoSlice::new(wildmat.as_str().as_bytes()),
                    IoSlice::new(crate::CRLF),
                ],
            )
            .await
        }
        None => {
            write_slices(
                writer,
                &mut [
                    IoSlice::new(b"LIST "),
                    IoSlice::new(kind.as_wire()),
                    IoSlice::new(crate::CRLF),
                ],
            )
            .await
        }
    }
}

async fn write_authinfo_request_wire<W>(
    writer: &mut W,
    kind: AuthInfoKind,
    value: &[u8],
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_slices(
        writer,
        &mut [
            IoSlice::new(b"AUTHINFO "),
            IoSlice::new(kind.as_wire()),
            IoSlice::new(b" "),
            IoSlice::new(value),
            IoSlice::new(crate::CRLF),
        ],
    )
    .await
}

async fn write_simple_request_wire<W>(writer: &mut W, verb: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_slices(writer, &mut [IoSlice::new(verb), IoSlice::new(crate::CRLF)]).await
}

async fn write_takethis_request_wire<W>(
    writer: &mut W,
    message_id: &MessageId<'_>,
    article: &ArticleTransfer<'_>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_message_id_request_wire(writer, b"TAKETHIS ", message_id).await?;
    write_dot_stuffed_article(writer, article.as_bytes()).await
}

async fn write_dot_stuffed_article<W>(writer: &mut W, payload: &[u8]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        writer.write_all(DOT_TERMINATOR).await?;
        return Ok(());
    }

    for line in crlf_normalized_payload_lines(payload) {
        if line.starts_with(b".") {
            let mut slices = [
                IoSlice::new(b"."),
                IoSlice::new(line),
                IoSlice::new(crate::CRLF),
            ];
            write_all_vectored(writer, &mut slices).await?;
        } else {
            let mut slices = [IoSlice::new(line), IoSlice::new(crate::CRLF)];
            write_all_vectored(writer, &mut slices).await?;
        }
    }

    writer.write_all(DOT_TERMINATOR).await
}

async fn write_slices<W>(writer: &mut W, slices: &mut [IoSlice<'_>]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_all_vectored(writer, slices).await
}

async fn write_all_vectored<W>(writer: &mut W, slices: &mut [IoSlice<'_>]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut remaining = slices;
    while !remaining.is_empty() {
        let written =
            poll_fn(|cx| Pin::new(&mut *writer).poll_write_vectored(cx, remaining)).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write buffers",
            ));
        }
        IoSlice::advance_slices(&mut remaining, written);
    }

    Ok(())
}

async fn run_reader_task<R>(
    reader: R,
    read_chunk_bytes: usize,
    inflight_rx: mpsc::Receiver<InFlightRequest>,
    poisoned: Arc<Mutex<Option<SharedEngineError>>>,
    writer_abort: tokio::task::AbortHandle,
    gate: Arc<PipelineGate>,
    capability_list: Arc<Mutex<Option<CapabilityList>>>,
) where
    R: AsyncRead + Unpin,
{
    let read_chunk_bytes = read_chunk_bytes.max(1);
    let mut inflight_rx = inflight_rx;
    let mut receiver = BufferedResponseReceiver::new(reader);

    while let Some(inflight_request) = inflight_rx.recv().await {
        let InFlightRequest {
            request,
            kind,
            response_tx,
            barrier_guard,
            mark_capabilities_on_success,
            invalidate_capabilities_on_success,
            proceed_tx,
        } = inflight_request;
        match receiver.receive(kind, read_chunk_bytes).await {
            Ok(mut response) => {
                if let Some(proceed_tx) = proceed_tx {
                    let proceed = matches!(
                        (kind, response.status().as_u16()),
                        (RequestKind::Post, 340) | (RequestKind::Ihave, 335)
                    );
                    let _ = proceed_tx.send(proceed);
                    if proceed {
                        match receiver.receive(kind, read_chunk_bytes).await {
                            Ok(final_response) => response = final_response,
                            Err(err) => {
                                let error = shared_engine_error_from_client(err);
                                let _ = response_tx.send(Err(error.clone()));
                                gate.end_inflight();
                                writer_abort.abort();
                                poison_reader_engine(&poisoned, &mut inflight_rx, error).await;
                                return;
                            }
                        }
                    }
                }
                let transition = {
                    let mut capability_list = capability_list.lock().await;
                    store_capability_transition(
                        &mut capability_list,
                        kind,
                        &response,
                        mark_capabilities_on_success,
                        invalidate_capabilities_on_success,
                    )
                };
                if let Err(err) = transition {
                    let _ = response_tx.send(Err(shared_engine_error_from_client(err)));
                    drop(barrier_guard);
                    gate.end_inflight();
                    continue;
                }
                if kind == RequestKind::Quit && response.status().as_u16() == 205 {
                    gate.closed.store(true, Ordering::Release);
                }
                let response = CompletedResponse::Owned(response);
                let _ = response_tx.send(Ok(CompletedRequest { request, response }));
                drop(barrier_guard);
                gate.end_inflight();
            }
            Err(err) => {
                drop(proceed_tx);
                let error = shared_engine_error_from_client(err);
                let _ = response_tx.send(Err(error.clone()));
                gate.end_inflight();
                writer_abort.abort();
                poison_reader_engine(&poisoned, &mut inflight_rx, error).await;
                return;
            }
        }
    }
}

pub(crate) async fn read_into_pending_bytes<R>(
    reader: &mut R,
    pending_read: &mut BytesMut,
    read_chunk_bytes: usize,
) -> io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let read_len = read_chunk_bytes.max(1);
    let spare_capacity = pending_read.capacity().saturating_sub(pending_read.len());
    if spare_capacity < read_len && spare_capacity < MIN_PENDING_READ_SPARE_BYTES {
        pending_read.reserve(read_len);
    }
    let read_len = read_len.min(
        pending_read
            .capacity()
            .saturating_sub(pending_read.len())
            .max(1),
    );
    poll_fn(|cx| {
        let spare = pending_read.spare_capacity_mut();
        let mut read_buf = ReadBuf::uninit(&mut spare[..read_len]);
        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                let read = read_buf.filled().len();
                // `poll_read` initialized exactly `read` bytes in the spare capacity.
                unsafe {
                    pending_read.advance_mut(read);
                }
                std::task::Poll::Ready(Ok(read))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn poison_writer_engine(
    poisoned: &Arc<Mutex<Option<SharedEngineError>>>,
    request_rx: &mut mpsc::Receiver<QueuedRequest>,
    error: SharedEngineError,
) {
    store_poisoned(poisoned, &error).await;
    while let Ok(queued) = request_rx.try_recv() {
        let _ = queued.response_tx.send(Err(error.clone()));
    }
}

async fn poison_reader_engine(
    poisoned: &Arc<Mutex<Option<SharedEngineError>>>,
    inflight_rx: &mut mpsc::Receiver<InFlightRequest>,
    error: SharedEngineError,
) {
    store_poisoned(poisoned, &error).await;
    while let Ok(request) = inflight_rx.try_recv() {
        let _ = request.response_tx.send(Err(error.clone()));
    }
}

async fn store_poisoned(
    poisoned: &Arc<Mutex<Option<SharedEngineError>>>,
    error: &SharedEngineError,
) {
    let mut guard = poisoned.lock().await;
    if guard.is_none() {
        *guard = Some(error.clone());
    }
}

fn shared_engine_error_from_client(err: ClientError) -> SharedEngineError {
    match err {
        ClientError::Io(err) => SharedEngineError::Io {
            kind: err.kind(),
            message: err.to_string(),
        },
        ClientError::UnexpectedEof => SharedEngineError::UnexpectedEof,
        ClientError::InvalidStatusLine => SharedEngineError::InvalidStatusLine,
        ClientError::ConnectionClosed => SharedEngineError::ConnectionClosed,
        ClientError::CapabilitiesUnavailable => SharedEngineError::CapabilitiesUnavailable,
        ClientError::InvalidMessageId
        | ClientError::MissingMessageId
        | ClientError::InvalidGroupName
        | ClientError::MissingGroupName
        | ClientError::InvalidWildmat
        | ClientError::MissingWildmat
        | ClientError::InvalidDate
        | ClientError::MissingDate
        | ClientError::InvalidTime
        | ClientError::MissingTime
        | ClientError::InvalidAuthInfoValue
        | ClientError::MissingAuthInfoValue
        | ClientError::MissingArticleBody
        | ClientError::InvalidHeaderName
        | ClientError::MissingHeaderName
        | ClientError::InvalidArticleSelector
        | ClientError::MissingArticleSelector
        | ClientError::InvalidListGroupRange
        | ClientError::InvalidCapabilityKeyword
        | ClientError::ConflictingArguments
        | ClientError::InvalidSession { .. }
        | ClientError::UnexpectedArticleResponse { .. } => SharedEngineError::ConnectionClosed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll};
    use tokio::io::AsyncReadExt;

    struct ProbeReader {
        data: Vec<u8>,
        offset: usize,
        max_requested: usize,
    }

    impl ProbeReader {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                offset: 0,
                max_requested: 0,
            }
        }
    }

    impl AsyncRead for ProbeReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.max_requested = self.max_requested.max(buf.remaining());
            let available = self.data.len() - self.offset;
            let to_copy = available.min(buf.remaining());
            if to_copy != 0 {
                let start = self.offset;
                let end = start + to_copy;
                buf.put_slice(&self.data[start..end]);
                self.offset = end;
            }
            Poll::Ready(Ok(()))
        }
    }

    async fn assert_read_request(stream: &mut tokio::net::TcpStream, expected: &[u8]) {
        let mut request = vec![0_u8; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
    }

    #[tokio::test]
    async fn write_request_wire_streams_takethis_without_full_buffer_copy() {
        let (client, server) = tokio::io::duplex(4096);
        let (_client_reader, mut client_writer) = tokio::io::split(client);
        let (mut server_reader, _server_writer) = tokio::io::split(server);
        let request = Request::TakeThis {
            message_id: MessageId::from_borrowed("<stream@test>").unwrap(),
            article: ArticleTransfer::from_borrowed(b".first\nsecond\r\nthird"),
        };

        write_request_wire(
            // DuplexStream split writer matches AsyncWrite contract used by OwnedWriteHalf.
            &mut client_writer,
            &request,
        )
        .await
        .unwrap();

        let expected = b"TAKETHIS <stream@test>\r\n..first\r\nsecond\r\nthird\r\n.\r\n";
        let mut actual = vec![0_u8; expected.len()];
        server_reader.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn owned_pending_read_honors_chunk_size_and_grows_past_prealloc() {
        let mut reader = ProbeReader::new(b"abcdef");
        let mut pending_read = BytesMut::with_capacity(OWNED_RESPONSE_PREALLOC_BYTES);

        let read = read_into_pending_bytes(&mut reader, &mut pending_read, 3)
            .await
            .unwrap();
        assert_eq!(read, 3);
        assert_eq!(reader.max_requested, 3);
        assert_eq!(&pending_read[..], b"abc");

        pending_read.resize(OWNED_RESPONSE_PREALLOC_BYTES, b'x');
        let mut reader = ProbeReader::new(b"z");
        let read = read_into_pending_bytes(&mut reader, &mut pending_read, 1)
            .await
            .unwrap();
        assert_eq!(read, 1);
        assert_eq!(pending_read.len(), OWNED_RESPONSE_PREALLOC_BYTES + 1);
        assert_eq!(pending_read[OWNED_RESPONSE_PREALLOC_BYTES], b'z');
    }

    #[tokio::test]
    async fn owned_pending_read_uses_sufficient_spare_capacity_without_growth() {
        let mut reader = ProbeReader::new(&[b'x'; 512]);
        let mut pending_read = BytesMut::with_capacity(1024);
        pending_read.resize(768, b'p');

        let read = read_into_pending_bytes(&mut reader, &mut pending_read, 512)
            .await
            .unwrap();

        assert_eq!(read, 256);
        assert_eq!(reader.max_requested, 256);
        assert_eq!(pending_read.capacity(), 1024);
        assert_eq!(pending_read.len(), 1024);
    }

    #[tokio::test]
    async fn client_connection_fetches_article_and_parses_zero_copy_view() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <client@test>\r\n").await;

            stream
                .write_all(
                    b"220 1 <client@test> article follows\r\nSubject: Client\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let response = connection
            .article(MessageId::from_str_or_wrap("client@test").unwrap())
            .await
            .unwrap();
        let article = response.parse_article().unwrap();

        assert_eq!(response.kind(), RequestKind::Article);
        assert_eq!(response.status().as_u16(), 220);
        assert_eq!(article.message_id.as_str(), "<client@test>");
        assert_eq!(
            article.headers.unwrap().get("Subject"),
            Some(&b"Client"[..])
        );
        assert_eq!(article.body.as_deref(), Some(&b"payload\r\n"[..]));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_supports_current_and_numeric_article_selectors() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE\r\n").await;
            stream
                .write_all(
                    b"220 1 <current@test> article follows\r\nSubject: Current\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
            assert_read_request(&mut stream, b"BODY 42\r\n").await;
            stream
                .write_all(b"222 42 <forty-two@test> body follows\r\nbody\r\n.\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let current = connection.article_current().await.unwrap();
        let body = connection.body_selector("42").await.unwrap();

        assert_eq!(current.kind(), RequestKind::Article);
        assert_eq!(current.status().as_u16(), 220);
        assert_eq!(
            current.parse_article().unwrap().message_id.as_str(),
            "<current@test>"
        );
        assert_eq!(body.kind(), RequestKind::Body);
        assert_eq!(body.status().as_u16(), 222);
        assert_eq!(
            body.parse_article().unwrap().message_id.as_str(),
            "<forty-two@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_head_and_stat_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"HEAD <head@test>\r\n").await;
            stream
                .write_all(b"221 1 <head@test> article retrieved\r\nSubject: Head\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STAT <stat@test>\r\n").await;
            stream
                .write_all(b"223 1 <stat@test> article retrieved\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let head = connection
            .head(MessageId::from_str_or_wrap("head@test").unwrap())
            .await
            .unwrap();
        let stat = connection
            .stat(MessageId::from_str_or_wrap("stat@test").unwrap())
            .await
            .unwrap();

        assert_eq!(head.kind(), RequestKind::Head);
        assert_eq!(head.status().as_u16(), 221);
        assert_eq!(
            head.parse_article()
                .unwrap()
                .headers
                .unwrap()
                .get("Subject"),
            Some(&b"Head"[..])
        );

        assert_eq!(stat.kind(), RequestKind::Stat);
        assert_eq!(stat.status().as_u16(), 223);
        assert_eq!(
            stat.parse_article().unwrap().message_id.as_str(),
            "<stat@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_returns_single_line_article_error_frame() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <missing@test>\r\n").await;

            stream
                .write_all(b"430 no article with that message-id\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let response = connection
            .article(MessageId::from_str_or_wrap("missing@test").unwrap())
            .await
            .unwrap();

        assert_eq!(response.kind(), RequestKind::Article);
        assert_eq!(response.status().as_u16(), 430);
        assert_eq!(
            response.as_bytes(),
            b"430 no article with that message-id\r\n"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_execute_exchange_returns_request_and_response() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"BODY <pair@test>\r\n").await;

            stream
                .write_all(b"222 1 <pair@test> body follows\r\npair body\r\n.\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let exchange = connection
            .body_exchange(MessageId::from_str_or_wrap("pair@test").unwrap())
            .await
            .unwrap();

        assert_eq!(
            exchange.request(),
            &Request::Body {
                article_ref: ArticleRef::MessageId(
                    MessageId::from_str_or_wrap("pair@test").unwrap()
                )
            }
        );
        assert_eq!(exchange.response().status().as_u16(), 222);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_exchange_into_parts_returns_literal_pair() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"STAT <parts@test>\r\n").await;

            stream
                .write_all(b"223 1 <parts@test> article retrieved\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let exchange = connection
            .stat_exchange(MessageId::from_str_or_wrap("parts@test").unwrap())
            .await
            .unwrap();
        let (request, response) = exchange.into_parts();

        assert_eq!(
            request,
            Request::Stat {
                article_ref: ArticleRef::MessageId(
                    MessageId::from_str_or_wrap("parts@test").unwrap()
                )
            }
        );
        assert_eq!(response.kind(), RequestKind::Stat);
        assert_eq!(response.status().as_u16(), 223);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_list_family_and_general_raw_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"LIST\r\n").await;
            stream.write_all(crate::LIST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE\r\n").await;
            stream.write_all(crate::LIST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE.TIMES\r\n").await;
            stream
                .write_all(crate::LIST_ACTIVE_TIMES_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE.TIMES comp.lang.*\r\n").await;
            stream
                .write_all(crate::LIST_ACTIVE_TIMES_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST NEWSGROUPS\r\n").await;
            stream
                .write_all(crate::LIST_NEWSGROUPS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST NEWSGROUPS comp.lang.*\r\n").await;
            stream
                .write_all(crate::LIST_NEWSGROUPS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST OVERVIEW.FMT\r\n").await;
            stream
                .write_all(crate::LIST_OVERVIEW_FMT_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST HEADERS\r\n").await;
            stream
                .write_all(crate::LIST_HEADERS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST DISTRIB.PATS\r\n").await;
            stream
                .write_all(crate::LIST_DISTRIB_PATS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HELP\r\n").await;
            stream.write_all(crate::HELP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            stream.write_all(b"111 20260515120000\r\n").await.unwrap();
            assert_read_request(&mut stream, b"MODE READER\r\n").await;
            stream
                .write_all(b"201 posting not permitted\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"MODE STREAM\r\n").await;
            stream
                .write_all(b"203 streaming enabled\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"QUIT\r\n").await;
            stream.write_all(crate::QUIT_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let list = connection.list().await.unwrap();
        let list_active = connection.list_active().await.unwrap();
        let list_active_times = connection.list_active_times().await.unwrap();
        let list_active_times_wildmat = connection
            .list_active_times_wildmat(Wildmat::from_borrowed("comp.lang.*").unwrap())
            .await
            .unwrap();
        let list_newsgroups = connection.list_newsgroups().await.unwrap();
        let list_newsgroups_wildmat = connection
            .list_newsgroups_wildmat(Wildmat::from_borrowed("comp.lang.*").unwrap())
            .await
            .unwrap();
        let list_overview_fmt = connection.list_overview_fmt().await.unwrap();
        let list_headers = connection.list_headers().await.unwrap();
        let list_distrib_pats = connection.list_distrib_pats().await.unwrap();
        let help = connection.help().await.unwrap();
        let capabilities = connection.capabilities().await.unwrap();
        let date = connection.date().await.unwrap();
        let mode_reader = connection.mode_reader().await.unwrap();
        let mode_stream = connection.mode_stream().await.unwrap();
        let quit = connection.quit().await.unwrap();

        assert_eq!(list.kind(), RequestKind::List);
        assert_eq!(list.status().as_u16(), 215);
        assert_eq!(list.as_bytes(), crate::LIST_RESPONSE);
        assert_eq!(list_active.kind(), RequestKind::ListActive);
        assert_eq!(list_active.status().as_u16(), 215);
        assert_eq!(list_active.as_bytes(), crate::LIST_RESPONSE);
        assert_eq!(list_active_times.kind(), RequestKind::ListActiveTimes);
        assert_eq!(list_active_times.status().as_u16(), 215);
        assert_eq!(
            list_active_times.as_bytes(),
            crate::LIST_ACTIVE_TIMES_RESPONSE
        );
        assert_eq!(
            list_active_times_wildmat.kind(),
            RequestKind::ListActiveTimes
        );
        assert_eq!(list_active_times_wildmat.status().as_u16(), 215);
        assert_eq!(
            list_active_times_wildmat.as_bytes(),
            crate::LIST_ACTIVE_TIMES_RESPONSE
        );
        assert_eq!(list_newsgroups.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups.status().as_u16(), 215);
        assert_eq!(list_newsgroups.as_bytes(), crate::LIST_NEWSGROUPS_RESPONSE);
        assert_eq!(list_newsgroups_wildmat.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups_wildmat.status().as_u16(), 215);
        assert_eq!(
            list_newsgroups_wildmat.as_bytes(),
            crate::LIST_NEWSGROUPS_RESPONSE
        );
        assert_eq!(list_overview_fmt.kind(), RequestKind::ListOverviewFmt);
        assert_eq!(list_overview_fmt.status().as_u16(), 215);
        assert_eq!(
            list_overview_fmt.as_bytes(),
            crate::LIST_OVERVIEW_FMT_RESPONSE
        );
        assert_eq!(list_headers.kind(), RequestKind::ListHeaders);
        assert_eq!(list_headers.status().as_u16(), 215);
        assert_eq!(list_headers.as_bytes(), crate::LIST_HEADERS_RESPONSE);
        assert_eq!(list_distrib_pats.kind(), RequestKind::ListDistribPats);
        assert_eq!(list_distrib_pats.status().as_u16(), 215);
        assert_eq!(
            list_distrib_pats.as_bytes(),
            crate::LIST_DISTRIB_PATS_RESPONSE
        );

        assert_eq!(help.kind(), RequestKind::Help);
        assert_eq!(help.status().as_u16(), 100);
        assert_eq!(help.as_bytes(), crate::HELP_RESPONSE);

        assert_eq!(capabilities.kind(), RequestKind::Capabilities);
        assert_eq!(capabilities.status().as_u16(), 101);
        assert_eq!(
            capabilities.as_bytes(),
            b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n"
        );

        assert_eq!(date.kind(), RequestKind::Date);
        assert_eq!(date.status().as_u16(), 111);
        assert_eq!(date.as_bytes(), b"111 20260515120000\r\n");

        assert_eq!(mode_reader.kind(), RequestKind::ModeReader);
        assert_eq!(mode_reader.status().as_u16(), 201);
        assert_eq!(mode_reader.as_bytes(), b"201 posting not permitted\r\n");

        assert_eq!(mode_stream.kind(), RequestKind::ModeStream);
        assert_eq!(mode_stream.status().as_u16(), 203);
        assert_eq!(mode_stream.as_bytes(), b"203 streaming enabled\r\n");

        assert_eq!(quit.kind(), RequestKind::Quit);
        assert_eq!(quit.status().as_u16(), 205);
        assert_eq!(quit.as_bytes(), crate::QUIT_RESPONSE);

        server.await.unwrap();
    }

    fn expected_dot_stuffed_article(article: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        if article.is_empty() {
            body.extend_from_slice(DOT_TERMINATOR);
            return body;
        }
        for line in crlf_normalized_payload_lines(article) {
            if line.starts_with(b".") {
                body.extend_from_slice(b".");
            }
            body.extend_from_slice(line);
            body.extend_from_slice(crate::CRLF);
        }
        body.extend_from_slice(DOT_TERMINATOR);
        body
    }

    #[tokio::test]
    async fn post_article_writes_dot_stuffed_body_only_after_340() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let article = b".dot\nsecond\r\n";
        let expected_body = expected_dot_stuffed_article(article);
        let (posted_tx, posted_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 server ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"POST\r\n").await;
            posted_tx.send(()).unwrap();
            stream
                .write_all(b"340 send article to be posted\r\n")
                .await
                .unwrap();
            let mut body = vec![0_u8; expected_body.len()];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected_body);
            assert!(body.ends_with(DOT_TERMINATOR));
            assert!(body.windows(6).any(|window| window == b"..dot\r"));
            stream
                .write_all(b"240 article received ok\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            stream.write_all(b"111 20260515120000\r\n").await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let posting = connection.clone();
        let post = tokio::spawn(async move {
            posting
                .post_article(ArticleTransfer::from_owned(article))
                .await
        });
        posted_rx.await.unwrap();
        let date = connection.date();
        let (post, date) = tokio::join!(post, date);
        assert_eq!(
            post.unwrap().unwrap().as_bytes(),
            b"240 article received ok\r\n"
        );
        assert_eq!(date.unwrap().status().as_u16(), 111);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn post_article_sends_nothing_after_440() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 server ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"POST\r\n").await;
            let pending =
                tokio::time::timeout(std::time::Duration::from_millis(100), stream.read_u8()).await;
            assert!(pending.is_err(), "article bytes followed a 440 offer");
            stream
                .write_all(b"440 posting not permitted\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"QUIT\r\n").await;
            stream.write_all(crate::QUIT_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let post = connection
            .post_article(ArticleTransfer::from_owned(b"Subject: one\r\n\r\nbody\r\n"))
            .await
            .unwrap();
        assert_eq!(post.as_bytes(), b"440 posting not permitted\r\n");
        connection.quit().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ihave_article_writes_body_only_after_335() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 server ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"IHAVE <article@test>\r\n").await;
            stream
                .write_all(b"335 send article to be transferred\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"Subject: one\r\n\r\nbody\r\n.\r\n").await;
            stream
                .write_all(b"235 article transferred ok\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let response = connection
            .ihave_article_exchange(
                MessageId::from_borrowed("<article@test>").unwrap(),
                ArticleTransfer::from_owned(b"Subject: one\r\n\r\nbody\r\n"),
            )
            .await
            .unwrap();
        assert_eq!(
            response.response().as_bytes(),
            b"235 article transferred ok\r\n"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ihave_article_sends_nothing_after_435() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 server ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"IHAVE <article@test>\r\n").await;
            let pending =
                tokio::time::timeout(std::time::Duration::from_millis(100), stream.read_u8()).await;
            assert!(pending.is_err(), "article bytes followed a 435 offer");
            stream
                .write_all(b"435 article not wanted\r\n")
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let response = client
            .ihave_article("<article@test>", b"Subject: one\r\n\r\nbody\r\n")
            .await
            .unwrap();
        assert_eq!(response.as_bytes(), b"435 article not wanted\r\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_group_listgroup_last_and_next_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"GROUP alt.test\r\n").await;
            stream.write_all(crate::GROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP comp.lang.rust 1-\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP alt.test 1-10\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LAST\r\n").await;
            stream.write_all(crate::LAST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"NEXT\r\n").await;
            stream.write_all(crate::NEXT_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let group = connection
            .group(GroupName::from_owned("alt.test").unwrap())
            .await
            .unwrap();
        let listgroup_current = connection.listgroup_current().await.unwrap();
        let listgroup_range = connection
            .listgroup_group_range(
                GroupName::from_owned("comp.lang.rust").unwrap(),
                ListGroupRange::from_owned("1-").unwrap(),
            )
            .await
            .unwrap();
        let listgroup = connection
            .listgroup_group_range(
                GroupName::from_owned("alt.test").unwrap(),
                ListGroupRange::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        let last = connection.last().await.unwrap();
        let next = connection.next().await.unwrap();

        assert_eq!(group.kind(), RequestKind::Group);
        assert_eq!(group.status().as_u16(), 211);
        assert_eq!(group.as_bytes(), crate::GROUP_RESPONSE);
        assert_eq!(listgroup_current.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_current.status().as_u16(), 211);
        assert_eq!(listgroup_current.as_bytes(), crate::LISTGROUP_RESPONSE);
        assert_eq!(listgroup_range.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_range.status().as_u16(), 211);
        assert_eq!(listgroup_range.as_bytes(), crate::LISTGROUP_RESPONSE);
        assert_eq!(listgroup.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup.status().as_u16(), 211);
        assert_eq!(listgroup.as_bytes(), crate::LISTGROUP_RESPONSE);
        assert_eq!(last.kind(), RequestKind::Last);
        assert_eq!(last.status().as_u16(), 223);
        assert_eq!(last.as_bytes(), crate::LAST_RESPONSE);
        assert_eq!(next.kind(), RequestKind::Next);
        assert_eq!(next.status().as_u16(), 223);
        assert_eq!(next.as_bytes(), crate::NEXT_RESPONSE);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_newgroups_and_newnews_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"NEWGROUPS 20260101 000000 GMT\r\n").await;
            stream.write_all(crate::NEWGROUPS_RESPONSE).await.unwrap();
            assert_read_request(
                &mut stream,
                b"NEWNEWS comp.lang.*,alt.test 20260101 000000\r\n",
            )
            .await;
            stream.write_all(crate::NEWNEWS_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let newgroups = connection
            .newgroups(
                NntpDate::from_owned("20260101").unwrap(),
                NntpTime::from_owned("000000").unwrap(),
                true,
            )
            .await
            .unwrap();
        let newnews = connection
            .newnews(
                Wildmat::from_owned("comp.lang.*,alt.test").unwrap(),
                NntpDate::from_owned("20260101").unwrap(),
                NntpTime::from_owned("000000").unwrap(),
                false,
            )
            .await
            .unwrap();

        assert_eq!(newgroups.kind(), RequestKind::NewGroups);
        assert_eq!(newgroups.status().as_u16(), 231);
        assert_eq!(newgroups.as_bytes(), crate::NEWGROUPS_RESPONSE);
        assert_eq!(newnews.kind(), RequestKind::NewNews);
        assert_eq!(newnews.status().as_u16(), 230);
        assert_eq!(newnews.as_bytes(), crate::NEWNEWS_RESPONSE);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_remaining_rfc_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"POST\r\n").await;
            stream.write_all(crate::POST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"IHAVE <ihave@test>\r\n").await;
            stream.write_all(crate::IHAVE_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CHECK <check@test>\r\n").await;
            stream.write_all(crate::CHECK_RESPONSE).await.unwrap();
            assert_read_request(
                &mut stream,
                b"TAKETHIS <take@test>\r\nSubject: Take\r\n\r\n..line\r\nbody\r\n.\r\n",
            )
            .await;
            stream.write_all(crate::TAKETHIS_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"AUTHINFO USER bench-user\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO PASS bench-pass\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let post = connection.post().await.unwrap();
        let ihave = connection
            .ihave(MessageId::from_str_or_wrap("ihave@test").unwrap())
            .await
            .unwrap();
        let check = connection
            .check(MessageId::from_str_or_wrap("check@test").unwrap())
            .await
            .unwrap();
        let takethis = connection
            .takethis(
                MessageId::from_str_or_wrap("take@test").unwrap(),
                ArticleTransfer::from_owned(b"Subject: Take\r\n\r\n.line\r\nbody"),
            )
            .await
            .unwrap();
        let auth_user = connection
            .authinfo_user(AuthInfoValue::from_owned("bench-user").unwrap())
            .await
            .unwrap();
        let auth_pass = connection
            .authinfo_pass(AuthInfoValue::from_owned("bench-pass").unwrap())
            .await
            .unwrap();
        let starttls = connection.starttls().await.unwrap();

        assert_eq!(post.kind(), RequestKind::Post);
        assert_eq!(post.status().as_u16(), 340);
        assert_eq!(ihave.kind(), RequestKind::Ihave);
        assert_eq!(ihave.status().as_u16(), 335);
        assert_eq!(check.kind(), RequestKind::Check);
        assert_eq!(check.status().as_u16(), 238);
        assert_eq!(takethis.kind(), RequestKind::TakeThis);
        assert_eq!(takethis.status().as_u16(), 239);
        assert_eq!(auth_user.kind(), RequestKind::AuthInfoUser);
        assert_eq!(auth_user.status().as_u16(), 281);
        assert_eq!(auth_pass.kind(), RequestKind::AuthInfoPass);
        assert_eq!(auth_pass.status().as_u16(), 281);
        assert_eq!(starttls.kind(), RequestKind::StartTls);
        assert_eq!(starttls.status().as_u16(), 382);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc3977_compliance_client_connection_negotiates_capabilities_before_starttls() {
        // RFC 3977 section 3.3 requires clients to discover CAPABILITIES
        // before treating extension commands as negotiated behavior, and RFC
        // 4642 section 2.2 places STARTTLS behind capability advertisement.
        // This benchmark client discovers the capability before issuing
        // STARTTLS, but this transport does not perform the subsequent TLS
        // stream upgrade.
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let result = tokio::time::timeout(Duration::from_millis(250), connection.starttls()).await;
        server.abort();
        let _ = server.await;

        assert!(
            result.is_ok(),
            "RFC 3977 and RFC 4642 require capability negotiation before STARTTLS, but the client did not complete the negotiated path"
        );
    }

    #[tokio::test]
    async fn client_connection_blocks_following_requests_behind_starttls_barrier() {
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();

            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            assert!(
                tokio::time::timeout(Duration::from_millis(100), async {
                    assert_read_request(&mut stream, b"QUIT\r\n").await;
                })
                .await
                .is_err(),
                "QUIT should not be pipelined behind STARTTLS before the TLS transition completes"
            );

            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"QUIT\r\n").await;
            stream.write_all(crate::QUIT_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let starttls = connection.starttls();
        let quit = connection.quit();

        let starttls = starttls.await.unwrap();
        let quit = quit.await.unwrap();

        assert_eq!(starttls.kind(), RequestKind::StartTls);
        assert_eq!(starttls.status().as_u16(), 382);
        assert_eq!(quit.kind(), RequestKind::Quit);
        assert_eq!(quit.status().as_u16(), 205);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_rejects_commands_after_quit_205() {
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"QUIT\r\n").await;
            stream.write_all(crate::QUIT_RESPONSE).await.unwrap();
            let extra = tokio::time::timeout(Duration::from_millis(150), async {
                let mut buf = [0_u8; 16];
                stream.read(&mut buf).await
            })
            .await;
            assert!(
                extra.is_err(),
                "a command after QUIT 205 must not be written"
            );
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let quit = connection.quit().await.unwrap();
        assert_eq!(quit.status().as_u16(), 205);
        let next = connection.date().await;
        assert!(
            matches!(next, Err(ClientError::ConnectionClosed)),
            "QUIT 205 leaves the connection unusable, got {next:?}"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_pipelines_check_commands() {
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nSTREAMING\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"CHECK <one@test>\r\n").await;
            let second = tokio::time::timeout(Duration::from_millis(200), async {
                assert_read_request(&mut stream, b"CHECK <two@test>\r\n").await;
            })
            .await;
            assert!(
                second.is_ok(),
                "CHECK may be pipelined before the previous CHECK response"
            );
            stream
                .write_all(b"238 <one@test> send article to be transferred\r\n")
                .await
                .unwrap();
            stream
                .write_all(b"438 <two@test> article not wanted\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        connection.capabilities().await.unwrap();
        let (first, second) = tokio::join!(
            connection.check(MessageId::from_str_or_wrap("one@test").unwrap()),
            connection.check(MessageId::from_str_or_wrap("two@test").unwrap()),
        );
        assert_eq!(first.unwrap().status().as_u16(), 238);
        assert_eq!(second.unwrap().status().as_u16(), 438);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_drains_earlier_responses_before_quit() {
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            let quit = tokio::time::timeout(Duration::from_millis(100), async {
                assert_read_request(&mut stream, b"QUIT\r\n").await;
            })
            .await;
            assert!(
                quit.is_err(),
                "QUIT waits until the earlier DATE response is finished"
            );
            stream.write_all(crate::DATE_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"QUIT\r\n").await;
            stream.write_all(crate::QUIT_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let (date, quit) = tokio::join!(connection.date(), connection.quit());
        assert_eq!(date.unwrap().status().as_u16(), 111);
        assert_eq!(quit.unwrap().status().as_u16(), 205);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_blocks_following_requests_behind_mode_reader() {
        use std::time::Duration;

        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"MODE READER\r\n").await;
            let following = tokio::time::timeout(Duration::from_millis(100), async {
                assert_read_request(&mut stream, b"DATE\r\n").await;
            })
            .await;
            assert!(
                following.is_err(),
                "DATE must wait until MODE READER completes"
            );
            stream.write_all(crate::MODE_READER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            stream.write_all(crate::DATE_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let (mode_reader, date) = tokio::join!(connection.mode_reader(), connection.date());
        assert_eq!(mode_reader.unwrap().status().as_u16(), 201);
        assert_eq!(date.unwrap().status().as_u16(), 111);
        server.await.unwrap();
    }

    #[test]
    fn command_coordination_separates_pipeline_session_and_continuation() {
        let article = RequestKind::Article.coordination();
        assert!(article.allows_throughput_pipeline());
        assert!(article.allows_following_pipeline());

        let group = RequestKind::Group.coordination();
        assert!(group.allows_following_pipeline());
        assert!(group.changes_session_state());
        assert!(!group.allows_throughput_pipeline());

        let mode_reader = RequestKind::ModeReader.coordination();
        assert!(!mode_reader.allows_following_pipeline());
        assert!(!mode_reader.requires_exclusive_connection());
        assert!(mode_reader.changes_session_state());
        assert!(request_kind_requires_barrier(RequestKind::ModeReader));

        let post = RequestKind::Post.coordination();
        assert!(post.enters_continuation());
        assert!(post.requires_exclusive_connection());
        assert!(!post.changes_session_state());

        let authinfo = RequestKind::AuthInfo.coordination();
        assert!(authinfo.enters_continuation());
        assert!(authinfo.requires_exclusive_connection());
        assert!(
            !RequestKind::AuthInfoUser
                .coordination()
                .enters_continuation()
        );

        let starttls = RequestKind::StartTls.coordination();
        assert!(starttls.requires_exclusive_connection());
        assert!(starttls.changes_session_state());
        assert!(!starttls.enters_continuation());

        let quit = RequestKind::Quit.coordination();
        assert!(quit.requires_exclusive_connection());
        assert!(!quit.allows_following_pipeline());

        assert!(
            RequestKind::Check
                .coordination()
                .allows_throughput_pipeline()
        );
        assert!(
            RequestKind::TakeThis
                .coordination()
                .allows_throughput_pipeline()
        );
        assert!(
            RequestKind::ModeStream
                .coordination()
                .allows_throughput_pipeline()
        );
        assert!(!request_kind_requires_barrier(RequestKind::Check));
        assert!(!request_kind_requires_barrier(RequestKind::ModeStream));
    }

    #[test]
    fn authinfo_state_coordination_waits_for_terminal_statuses() {
        assert!(request_kind_requires_barrier(RequestKind::AuthInfo));
        assert!(request_kind_invalidates_capabilities(RequestKind::AuthInfo));
        assert!(!response_invalidates_capabilities(
            RequestKind::AuthInfo,
            StatusCode::parse(b"383").unwrap()
        ));
        assert!(response_invalidates_capabilities(
            RequestKind::AuthInfo,
            StatusCode::parse(b"281").unwrap()
        ));
        assert!(response_invalidates_capabilities(
            RequestKind::AuthInfo,
            StatusCode::parse(b"283").unwrap()
        ));
    }

    #[tokio::test]
    async fn client_connection_does_not_probe_capabilities_between_authinfo_steps() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO USER bench-user\r\n").await;
            stream
                .write_all(b"381 password required\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO PASS bench-pass\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        connection.capabilities().await.unwrap();
        assert_eq!(
            connection
                .authinfo_user(AuthInfoValue::from_owned("bench-user").unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            381
        );
        assert_eq!(
            connection
                .authinfo_pass(AuthInfoValue::from_owned("bench-pass").unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            281
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_refreshes_capability_list_after_mode_reader() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"MODE READER\r\n").await;
            stream.write_all(crate::MODE_READER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER MSGID\r\nHDR\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        assert!(connection.capability_state().await.is_none());
        connection.capabilities().await.unwrap();
        let initial = connection.capability_state().await.unwrap();
        assert!(initial.get("READER").is_some());
        assert!(initial.get("OVER").is_none());

        connection
            .hdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        assert!(
            connection
                .capability_state()
                .await
                .unwrap()
                .get("READER")
                .is_some()
        );

        assert_eq!(
            connection.mode_reader().await.unwrap().status().as_u16(),
            201
        );
        assert!(connection.capability_state().await.is_none());

        connection
            .hdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        let refreshed = connection.capability_state().await.unwrap();
        assert!(refreshed.get("READER").is_none());
        assert_eq!(refreshed.get("HDR").unwrap().arguments(), &[] as &[&str]);
        assert_eq!(refreshed.get("over").unwrap().arguments(), ["MSGID"]);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_keeps_capabilities_until_authinfo_succeeds() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nAUTHINFO USER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO USER bench-user\r\n").await;
            stream
                .write_all(b"381 password required\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO PASS bench-pass\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nHDR\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        connection.capabilities().await.unwrap();
        assert!(
            connection
                .capability_state()
                .await
                .unwrap()
                .get("AUTHINFO")
                .is_some()
        );
        assert_eq!(
            connection
                .authinfo_user(AuthInfoValue::from_owned("bench-user").unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            381
        );
        assert_eq!(
            connection
                .capability_state()
                .await
                .unwrap()
                .get("AUTHINFO")
                .unwrap()
                .arguments(),
            ["USER"]
        );
        assert_eq!(
            connection
                .authinfo_pass(AuthInfoValue::from_owned("bench-pass").unwrap())
                .await
                .unwrap()
                .status()
                .as_u16(),
            281
        );
        assert!(connection.capability_state().await.is_none());
        connection
            .hdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        let refreshed = connection.capability_state().await.unwrap();
        assert!(refreshed.get("AUTHINFO").is_none());
        assert!(refreshed.get("HDR").is_some());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_clears_capabilities_after_starttls_and_stays_plaintext() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nHDR\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        client.capabilities().await.unwrap();
        assert!(
            client
                .capability_state()
                .await
                .unwrap()
                .get("STARTTLS")
                .is_some()
        );
        assert_eq!(client.starttls().await.unwrap().status().as_u16(), 382);
        assert!(client.capability_state().await.is_none());
        assert_eq!(
            client
                .hdr("Subject", "1-10")
                .await
                .unwrap()
                .status()
                .as_u16(),
            225
        );
        let refreshed = client.capability_state().await.unwrap();
        assert!(refreshed.get("STARTTLS").is_none());
        assert!(refreshed.get("HDR").is_some());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_retries_capability_preflight_after_non_list_response() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();

            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"501 capability keyword not understood\r\n")
                .await
                .unwrap();

            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        assert!(matches!(
            connection.capabilities().await,
            Err(ClientError::CapabilitiesUnavailable)
        ));
        let starttls = connection.starttls().await.unwrap();
        assert_eq!(starttls.kind(), RequestKind::StartTls);
        assert_eq!(starttls.status().as_u16(), 382);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_capability_list_stays_on_the_connection() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER EXTRA\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            stream.write_all(crate::DATE_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        assert!(matches!(
            connection.capabilities().await,
            Err(ClientError::CapabilitiesUnavailable)
        ));
        assert!(connection.capability_state().await.is_none());
        assert_eq!(
            connection.date().await.unwrap().as_bytes(),
            crate::DATE_RESPONSE
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dropped_mode_reader_clears_capabilities_before_the_next_command() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nHDR\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"MODE READER\r\n").await;
            stream.write_all(crate::MODE_READER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nHDR\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        connection.capabilities().await.unwrap();
        drop(
            connection
                .queue_request(Request::mode_reader())
                .await
                .unwrap(),
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if connection.capability_state().await.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropped MODE READER left the stored capability list");
        connection
            .hdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_hdr_and_xhdr_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"HDR Message-ID <headers@test>\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XHDR Subject 1-10\r\n").await;
            stream.write_all(crate::XHDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XHDR Message-ID <headers@test>\r\n").await;
            stream.write_all(crate::XHDR_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let hdr_range = connection
            .hdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        let hdr_message_id = connection
            .hdr(
                HeaderName::from_owned("Message-ID").unwrap(),
                ArticleSelector::from_owned("<headers@test>").unwrap(),
            )
            .await
            .unwrap();
        let xhdr_range = connection
            .xhdr(
                HeaderName::from_owned("Subject").unwrap(),
                ArticleSelector::from_owned("1-10").unwrap(),
            )
            .await
            .unwrap();
        let xhdr_message_id = connection
            .xhdr(
                HeaderName::from_owned("Message-ID").unwrap(),
                ArticleSelector::from_owned("<headers@test>").unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(hdr_range.kind(), RequestKind::Hdr);
        assert_eq!(hdr_range.status().as_u16(), 225);
        assert_eq!(hdr_range.as_bytes(), crate::HDR_RESPONSE);
        assert_eq!(hdr_message_id.kind(), RequestKind::Hdr);
        assert_eq!(hdr_message_id.status().as_u16(), 225);
        assert_eq!(hdr_message_id.as_bytes(), crate::HDR_RESPONSE);
        assert_eq!(xhdr_range.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_range.status().as_u16(), 221);
        assert_eq!(xhdr_range.as_bytes(), crate::XHDR_RESPONSE);
        assert_eq!(xhdr_message_id.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_message_id.status().as_u16(), 221);
        assert_eq!(xhdr_message_id.as_bytes(), crate::XHDR_RESPONSE);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_fetches_over_and_xover_frames() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"OVER 1-10\r\n").await;
            stream.write_all(crate::OVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"OVER <overview@test>\r\n").await;
            stream.write_all(crate::OVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XOVER 1-10\r\n").await;
            stream.write_all(crate::XOVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XOVER\r\n").await;
            stream.write_all(crate::XOVER_RESPONSE).await.unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let over_range = connection
            .over(ArticleSelector::from_owned("1-10").unwrap())
            .await
            .unwrap();
        let over_message_id = connection
            .over(ArticleSelector::from_owned("<overview@test>").unwrap())
            .await
            .unwrap();
        let xover_range = connection
            .xover(ListGroupRange::from_owned("1-10").unwrap())
            .await
            .unwrap();
        let xover_current = connection.xover_current().await.unwrap();

        assert_eq!(over_range.kind(), RequestKind::Over);
        assert_eq!(over_range.status().as_u16(), 224);
        assert_eq!(over_range.as_bytes(), crate::OVER_RESPONSE);
        assert_eq!(over_message_id.kind(), RequestKind::Over);
        assert_eq!(over_message_id.status().as_u16(), 224);
        assert_eq!(over_message_id.as_bytes(), crate::OVER_RESPONSE);
        assert_eq!(xover_range.kind(), RequestKind::Xover);
        assert_eq!(xover_range.status().as_u16(), 224);
        assert_eq!(xover_range.as_bytes(), crate::XOVER_RESPONSE);
        assert_eq!(xover_current.kind(), RequestKind::Xover);
        assert_eq!(xover_current.status().as_u16(), 224);
        assert_eq!(xover_current.as_bytes(), crate::XOVER_RESPONSE);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_defaults_to_framing_only_for_article_and_body() {
        assert_eq!(
            ClientOptions::default().article_validation,
            ArticleValidation::FramingOnly
        );
        for (kind, command, wire) in [
            (
                RequestKind::Article,
                &b"ARTICLE <validation@test>\r\n"[..],
                &b"220 1 <validation@test> follows\r\nSubject: Test\r\n\r\nbad\0body\r\n.\r\n"[..],
            ),
            (
                RequestKind::Body,
                &b"BODY <validation@test>\r\n"[..],
                &b"222 1 <validation@test> follows\r\nbad\0body\r\n.\r\n"[..],
            ),
        ] {
            for exchange in [false, true] {
                let listener =
                    crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    stream.write_all(b"201 ready\r\n").await.unwrap();
                    assert_read_request(&mut stream, command).await;
                    stream.write_all(wire).await.unwrap();
                    assert_read_request(&mut stream, b"STAT <next@test>\r\n").await;
                    stream
                        .write_all(b"223 2 <next@test> exists\r\n")
                        .await
                        .unwrap();
                });
                let client = Client::connect(addr).await.unwrap();
                let request = match kind {
                    RequestKind::Article => Request::article("validation@test").unwrap(),
                    RequestKind::Body => Request::body("validation@test").unwrap(),
                    _ => unreachable!(),
                };
                let article = if exchange {
                    client
                        .execute_exchange(request)
                        .await
                        .unwrap()
                        .into_parts()
                        .1
                } else {
                    client.execute(request).await.unwrap()
                };
                assert_eq!(article.as_bytes(), wire);
                assert!(article.content().contains(&0));
                assert_eq!(
                    article.article(),
                    Err(crate::ArticleParseError::InvalidBody)
                );
                assert!(article.clone().validate().is_err());
                assert_eq!(article.into_response().as_bytes(), wire);
                let next = client.stat("next@test").await.unwrap();
                assert_eq!(next.article().unwrap().message_id.as_str(), "<next@test>");
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn client_full_validation_rejects_malformed_article_and_body() {
        for (request, wire) in [
            (
                Request::article("validation@test").unwrap(),
                &b"220 1 <validation@test> follows\r\nSubject: Test\r\n\r\nbad\0body\r\n.\r\n"[..],
            ),
            (
                Request::body("validation@test").unwrap(),
                &b"222 1 <validation@test> follows\r\nbad\0body\r\n.\r\n"[..],
            ),
        ] {
            for exchange in [false, true] {
                let listener =
                    crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
                let addr = listener.local_addr().unwrap();
                let mut command = Vec::new();
                request.write_wire_to(&mut command);
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    stream.write_all(b"201 ready\r\n").await.unwrap();
                    assert_read_request(&mut stream, &command).await;
                    stream.write_all(wire).await.unwrap();
                });
                let client = Client::connect_with_options(
                    addr,
                    ClientOptions {
                        article_validation: ArticleValidation::Full,
                        ..ClientOptions::default()
                    },
                )
                .await
                .unwrap();
                let error = if exchange {
                    client.execute_exchange(request.clone()).await.unwrap_err()
                } else {
                    client.execute(request.clone()).await.unwrap_err()
                };
                assert!(matches!(error, ClientError::InvalidStatusLine));
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn client_article_returns_owned_article_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <surface@test>\r\n").await;

            stream
                .write_all(
                    b"220 1 <surface@test> article follows\r\nSubject: Surface\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let article = client.article("surface@test").await.unwrap();
        let parsed = article.article().unwrap();

        assert_eq!(article.kind(), RequestKind::Article);
        assert_eq!(article.status().as_u16(), 220);
        assert_eq!(parsed.message_id.as_str(), "<surface@test>");
        assert_eq!(
            parsed.headers.unwrap().get("Subject"),
            Some(&b"Surface"[..])
        );
        assert_eq!(parsed.body.as_deref(), Some(&b"payload\r\n"[..]));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_article_exchange_returns_request_and_article() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <exchange@test>\r\n").await;

            stream
                .write_all(
                    b"220 1 <exchange@test> article follows\r\nSubject: Exchange\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let exchange = client.article_exchange("exchange@test").await.unwrap();
        let parsed = exchange.article().article().unwrap();

        assert_eq!(
            exchange.request(),
            &Request::Article {
                article_ref: ArticleRef::MessageId(
                    MessageId::from_str_or_wrap("exchange@test").unwrap()
                )
            }
        );
        assert_eq!(exchange.article().status().as_u16(), 220);
        assert_eq!(parsed.message_id.as_str(), "<exchange@test>");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_article_exchange_into_parts_returns_literal_pair() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <pair-surface@test>\r\n").await;

            stream
                .write_all(
                    b"220 1 <pair-surface@test> article follows\r\nSubject: Pair\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let exchange = client.article_exchange("pair-surface@test").await.unwrap();
        let (request, article) = exchange.into_parts();
        let raw = article.clone().into_response();

        assert_eq!(
            request,
            Request::Article {
                article_ref: ArticleRef::MessageId(
                    MessageId::from_str_or_wrap("pair-surface@test").unwrap()
                )
            }
        );
        assert_eq!(article.status().as_u16(), 220);
        assert_eq!(raw.kind(), RequestKind::Article);
        assert_eq!(
            article.article().unwrap().message_id.as_str(),
            "<pair-surface@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_article_methods_support_current_and_numeric_selectors() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE\r\n").await;
            stream
                .write_all(
                    b"220 1 <surface-current@test> article follows\r\nSubject: Current\r\n\r\npayload\r\n.\r\n",
                )
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STAT 42\r\n").await;
            stream
                .write_all(b"223 42 <surface-42@test> article retrieved\r\n")
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let current = client.article_current().await.unwrap();
        let stat = client.stat_selector("42").await.unwrap();

        assert_eq!(current.kind(), RequestKind::Article);
        assert_eq!(current.status().as_u16(), 220);
        assert_eq!(
            current.article().unwrap().message_id.as_str(),
            "<surface-current@test>"
        );
        assert_eq!(stat.kind(), RequestKind::Stat);
        assert_eq!(stat.status().as_u16(), 223);
        assert_eq!(
            stat.article().unwrap().message_id.as_str(),
            "<surface-42@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_raw_methods_expose_list_family_and_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"LIST\r\n").await;
            stream.write_all(crate::LIST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE\r\n").await;
            stream.write_all(crate::LIST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE.TIMES\r\n").await;
            stream
                .write_all(crate::LIST_ACTIVE_TIMES_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST ACTIVE.TIMES comp.lang.*\r\n").await;
            stream
                .write_all(crate::LIST_ACTIVE_TIMES_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST NEWSGROUPS\r\n").await;
            stream
                .write_all(crate::LIST_NEWSGROUPS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST NEWSGROUPS comp.lang.*\r\n").await;
            stream
                .write_all(crate::LIST_NEWSGROUPS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST OVERVIEW.FMT\r\n").await;
            stream
                .write_all(crate::LIST_OVERVIEW_FMT_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST HEADERS\r\n").await;
            stream
                .write_all(crate::LIST_HEADERS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"LIST DISTRIB.PATS\r\n").await;
            stream
                .write_all(crate::LIST_DISTRIB_PATS_RESPONSE)
                .await
                .unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"DATE\r\n").await;
            stream.write_all(b"111 20260515120000\r\n").await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let list = client.list().await.unwrap();
        let list_active = client.list_active().await.unwrap();
        let list_active_times = client.list_active_times().await.unwrap();
        let list_active_times_wildmat = client
            .list_active_times_wildmat("comp.lang.*")
            .await
            .unwrap();
        let list_newsgroups = client.list_newsgroups().await.unwrap();
        let list_newsgroups_wildmat = client.list_newsgroups_wildmat("comp.lang.*").await.unwrap();
        let list_overview_fmt = client.list_overview_fmt().await.unwrap();
        let list_headers = client.list_headers().await.unwrap();
        let list_distrib_pats = client.list_distrib_pats().await.unwrap();
        let capabilities = client.capabilities().await.unwrap();
        let exchange = client.date_exchange().await.unwrap();

        assert_eq!(list.kind(), RequestKind::List);
        assert_eq!(list.status().as_u16(), 215);
        assert_eq!(list_active.kind(), RequestKind::ListActive);
        assert_eq!(list_active.status().as_u16(), 215);
        assert_eq!(list_active_times.kind(), RequestKind::ListActiveTimes);
        assert_eq!(list_active_times.status().as_u16(), 215);
        assert_eq!(
            list_active_times_wildmat.kind(),
            RequestKind::ListActiveTimes
        );
        assert_eq!(list_active_times_wildmat.status().as_u16(), 215);
        assert_eq!(list_newsgroups.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups.status().as_u16(), 215);
        assert_eq!(list_newsgroups_wildmat.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups_wildmat.status().as_u16(), 215);
        assert_eq!(list_overview_fmt.kind(), RequestKind::ListOverviewFmt);
        assert_eq!(list_overview_fmt.status().as_u16(), 215);
        assert_eq!(list_headers.kind(), RequestKind::ListHeaders);
        assert_eq!(list_headers.status().as_u16(), 215);
        assert_eq!(list_distrib_pats.kind(), RequestKind::ListDistribPats);
        assert_eq!(list_distrib_pats.status().as_u16(), 215);
        assert_eq!(capabilities.kind(), RequestKind::Capabilities);
        assert_eq!(capabilities.status().as_u16(), 101);
        assert_eq!(exchange.request(), &Request::Date);
        assert_eq!(exchange.response().status().as_u16(), 111);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_group_navigation_methods_expose_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"GROUP alt.test\r\n").await;
            stream.write_all(crate::GROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP comp.lang.rust 1-\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LISTGROUP alt.test 1-10\r\n").await;
            stream.write_all(crate::LISTGROUP_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"LAST\r\n").await;
            stream.write_all(crate::LAST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"NEXT\r\n").await;
            stream.write_all(crate::NEXT_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let group = client.group("alt.test").await.unwrap();
        let listgroup_current = client.listgroup_current().await.unwrap();
        let listgroup_range = client
            .listgroup_group_range("comp.lang.rust", "1-")
            .await
            .unwrap();
        let listgroup = client
            .listgroup_group_range("alt.test", "1-10")
            .await
            .unwrap();
        let last = client.last().await.unwrap();
        let next = client.next_exchange().await.unwrap();

        assert_eq!(group.kind(), RequestKind::Group);
        assert_eq!(group.status().as_u16(), 211);
        assert_eq!(listgroup_current.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_current.status().as_u16(), 211);
        assert_eq!(listgroup_range.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_range.status().as_u16(), 211);
        assert_eq!(listgroup.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup.status().as_u16(), 211);
        assert_eq!(last.kind(), RequestKind::Last);
        assert_eq!(last.status().as_u16(), 223);
        assert_eq!(next.request(), &Request::Next);
        assert_eq!(next.response().kind(), RequestKind::Next);
        assert_eq!(next.response().status().as_u16(), 223);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_discovery_methods_expose_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"NEWGROUPS 20260101 000000 GMT\r\n").await;
            stream.write_all(crate::NEWGROUPS_RESPONSE).await.unwrap();
            assert_read_request(
                &mut stream,
                b"NEWNEWS comp.lang.*,alt.test 20260101 000000\r\n",
            )
            .await;
            stream.write_all(crate::NEWNEWS_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let newgroups = client.newgroups("20260101", "000000", true).await.unwrap();
        let newnews = client
            .newnews_exchange("comp.lang.*,alt.test", "20260101", "000000", false)
            .await
            .unwrap();

        assert_eq!(newgroups.kind(), RequestKind::NewGroups);
        assert_eq!(newgroups.status().as_u16(), 231);
        assert_eq!(
            newnews
                .request()
                .discovery_datetime()
                .map(|(date, time, gmt)| (date.as_str(), time.as_str(), gmt)),
            Some(("20260101", "000000", false))
        );
        assert_eq!(
            newnews.request().wildmat().map(Wildmat::as_str),
            Some("comp.lang.*,alt.test")
        );
        assert_eq!(newnews.response().kind(), RequestKind::NewNews);
        assert_eq!(newnews.response().status().as_u16(), 230);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_remaining_rfc_methods_expose_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"POST\r\n").await;
            stream.write_all(crate::POST_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"IHAVE <ihave-surface@test>\r\n").await;
            stream.write_all(crate::IHAVE_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CHECK <check-surface@test>\r\n").await;
            stream.write_all(crate::CHECK_RESPONSE).await.unwrap();
            assert_read_request(
                &mut stream,
                b"TAKETHIS <take-surface@test>\r\nSubject: Surface\r\n\r\n..line\r\nbody\r\n.\r\n",
            )
            .await;
            stream.write_all(crate::TAKETHIS_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"AUTHINFO USER bench-user\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"AUTHINFO PASS bench-pass\r\n").await;
            stream.write_all(crate::AUTHINFO_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STARTTLS\r\n").await;
            stream.write_all(crate::STARTTLS_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let post = client.post().await.unwrap();
        let ihave = client.ihave("ihave-surface@test").await.unwrap();
        let check = client.check("check-surface@test").await.unwrap();
        let takethis = client
            .takethis(
                "take-surface@test",
                b"Subject: Surface\r\n\r\n.line\r\nbody",
            )
            .await
            .unwrap();
        let auth_user = client.authinfo_user("bench-user").await.unwrap();
        let auth_pass = client.authinfo_pass("bench-pass").await.unwrap();
        let starttls = client.starttls_exchange().await.unwrap();

        assert_eq!(post.kind(), RequestKind::Post);
        assert_eq!(post.status().as_u16(), 340);
        assert_eq!(ihave.kind(), RequestKind::Ihave);
        assert_eq!(ihave.status().as_u16(), 335);
        assert_eq!(check.kind(), RequestKind::Check);
        assert_eq!(check.status().as_u16(), 238);
        assert_eq!(takethis.kind(), RequestKind::TakeThis);
        assert_eq!(takethis.status().as_u16(), 239);
        assert_eq!(auth_user.kind(), RequestKind::AuthInfoUser);
        assert_eq!(auth_user.status().as_u16(), 281);
        assert_eq!(auth_pass.kind(), RequestKind::AuthInfoPass);
        assert_eq!(auth_pass.status().as_u16(), 281);
        assert_eq!(starttls.request(), &Request::StartTls);
        assert_eq!(starttls.response().kind(), RequestKind::StartTls);
        assert_eq!(starttls.response().status().as_u16(), 382);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_header_query_methods_expose_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"HDR Subject 1-10\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"HDR Message-ID <headers@test>\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XHDR Subject 1-10\r\n").await;
            stream.write_all(crate::XHDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XHDR Message-ID <headers@test>\r\n").await;
            stream.write_all(crate::XHDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"HDR Subject\r\n").await;
            stream.write_all(crate::HDR_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XHDR Message-ID\r\n").await;
            stream.write_all(crate::XHDR_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let hdr_range = client.hdr("Subject", "1-10").await.unwrap();
        let hdr_message_id = client.hdr("Message-ID", "<headers@test>").await.unwrap();
        let xhdr_range = client.xhdr("Subject", "1-10").await.unwrap();
        let xhdr_message_id = client
            .xhdr_exchange("Message-ID", "<headers@test>")
            .await
            .unwrap();
        let hdr_current = client.hdr_current("Subject").await.unwrap();
        let xhdr_current = client.xhdr_current("Message-ID").await.unwrap();

        assert_eq!(hdr_range.kind(), RequestKind::Hdr);
        assert_eq!(hdr_range.status().as_u16(), 225);
        assert_eq!(hdr_message_id.kind(), RequestKind::Hdr);
        assert_eq!(hdr_message_id.status().as_u16(), 225);
        assert_eq!(xhdr_range.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_range.status().as_u16(), 221);
        assert_eq!(
            xhdr_message_id
                .request()
                .header_query()
                .map(|(header, selector)| (header.as_str(), selector.map(ArticleSelector::as_str))),
            Some(("Message-ID", Some("<headers@test>")))
        );
        assert_eq!(xhdr_message_id.response().kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_message_id.response().status().as_u16(), 221);
        assert_eq!(hdr_current.kind(), RequestKind::Hdr);
        assert_eq!(hdr_current.status().as_u16(), 225);
        assert_eq!(xhdr_current.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_current.status().as_u16(), 221);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_overview_methods_expose_general_request_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nOVER\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"OVER 1-10\r\n").await;
            stream.write_all(crate::OVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"OVER <overview@test>\r\n").await;
            stream.write_all(crate::OVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XOVER 1-10\r\n").await;
            stream.write_all(crate::XOVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"OVER\r\n").await;
            stream.write_all(crate::OVER_RESPONSE).await.unwrap();
            assert_read_request(&mut stream, b"XOVER\r\n").await;
            stream.write_all(crate::XOVER_RESPONSE).await.unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let over_range = client.over("1-10").await.unwrap();
        let over_message_id = client.over("<overview@test>").await.unwrap();
        let xover_range = client.xover("1-10").await.unwrap();
        let over_current = client.over_current().await.unwrap();
        let xover_current = client.xover_current_exchange().await.unwrap();
        let xover_message_id = client.xover_exchange("<overview@test>").await;

        assert_eq!(over_range.kind(), RequestKind::Over);
        assert_eq!(over_range.status().as_u16(), 224);
        assert_eq!(over_message_id.kind(), RequestKind::Over);
        assert_eq!(over_message_id.status().as_u16(), 224);
        assert_eq!(xover_range.kind(), RequestKind::Xover);
        assert_eq!(xover_range.status().as_u16(), 224);
        assert_eq!(over_current.kind(), RequestKind::Over);
        assert_eq!(over_current.status().as_u16(), 224);
        assert_eq!(xover_current.request(), &Request::xover_current());
        assert_eq!(xover_current.response().kind(), RequestKind::Xover);
        assert_eq!(xover_current.response().status().as_u16(), 224);
        assert!(matches!(
            xover_message_id,
            Err(ClientError::InvalidArticleSelector)
        ));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_head_and_stat_return_article_surface() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"HEAD <head-surface@test>\r\n").await;
            stream
                .write_all(
                    b"221 1 <head-surface@test> article retrieved\r\nSubject: Surface Head\r\n.\r\n",
                )
                .await
                .unwrap();
            assert_read_request(&mut stream, b"STAT <stat-surface@test>\r\n").await;
            stream
                .write_all(b"223 1 <stat-surface@test> article retrieved\r\n")
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let head = client.head("head-surface@test").await.unwrap();
        let stat = client.stat("stat-surface@test").await.unwrap();

        assert_eq!(head.kind(), RequestKind::Head);
        assert_eq!(head.status().as_u16(), 221);
        assert_eq!(
            head.article().unwrap().headers.unwrap().get("Subject"),
            Some(&b"Surface Head"[..])
        );

        assert_eq!(stat.kind(), RequestKind::Stat);
        assert_eq!(stat.status().as_u16(), 223);
        assert_eq!(
            stat.article().unwrap().message_id.as_str(),
            "<stat-surface@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_execute_exchange_accepts_request_directly() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"BODY <direct@test>\r\n").await;

            stream
                .write_all(b"222 1 <direct@test> body follows\r\ndirect body\r\n.\r\n")
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let request = Request::Body {
            article_ref: ArticleRef::MessageId(MessageId::from_str_or_wrap("direct@test").unwrap()),
        };
        let exchange = client.execute_exchange(request.clone()).await.unwrap();

        assert_eq!(exchange.request(), &request);
        assert_eq!(exchange.article().status().as_u16(), 222);
        assert_eq!(
            exchange.article().article().unwrap().body.as_deref(),
            Some(&b"direct body\r\n"[..])
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_article_reports_unexpected_single_line_error_as_client_error() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"ARTICLE <missing-surface@test>\r\n").await;

            stream
                .write_all(b"430 no article with that message-id\r\n")
                .await
                .unwrap();
        });

        let client = Client::connect(addr).await.unwrap();
        let err = client.article("missing-surface@test").await.unwrap_err();
        assert!(matches!(err, ClientError::UnexpectedArticleResponse { .. }));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_supports_concurrent_request_futures_on_one_connection() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();

            let mut scratch = [0_u8; 128];
            let mut pending = Vec::new();
            while pending.iter().filter(|byte| **byte == b'\n').count() < 2 {
                let read = stream.read(&mut scratch).await.unwrap();
                assert_ne!(read, 0);
                pending.extend_from_slice(&scratch[..read]);
            }
            assert_eq!(
                &pending[..],
                b"ARTICLE <first@test>\r\nBODY <second@test>\r\n"
            );

            stream
                .write_all(
                    b"220 1 <first@test> article follows\r\nSubject: First\r\n\r\none\r\n.\r\n",
                )
                .await
                .unwrap();
            stream
                .write_all(b"222 1 <second@test> body follows\r\ntwo\r\n.\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let (first, second) = tokio::join!(
            connection.article(MessageId::from_str_or_wrap("first@test").unwrap()),
            connection.body(MessageId::from_str_or_wrap("second@test").unwrap())
        );

        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.status().as_u16(), 220);
        assert_eq!(second.status().as_u16(), 222);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_connection_single_flights_concurrent_capability_probes() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();
            assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();

            assert_read_request(&mut stream, b"OVER 1-1\r\n").await;
            stream
                .write_all(b"224 Overview information follows\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(&mut stream, b"OVER 1-1\r\n").await;
            stream
                .write_all(b"224 Overview information follows\r\n.\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let selector = || ArticleSelector::from_owned("1-1").unwrap();
        let (first, second) =
            tokio::join!(connection.over(selector()), connection.over(selector()));

        assert_eq!(first.unwrap().status().as_u16(), 224);
        assert_eq!(second.unwrap().status().as_u16(), 224);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cloned_client_connection_shares_one_engine() {
        let listener = crate::bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 client ready\r\n").await.unwrap();

            let mut pending = Vec::new();
            let mut scratch = [0_u8; 128];
            while pending.iter().filter(|byte| **byte == b'\n').count() < 2 {
                let read = stream.read(&mut scratch).await.unwrap();
                assert_ne!(read, 0);
                pending.extend_from_slice(&scratch[..read]);
            }

            assert_eq!(
                &pending[..],
                b"ARTICLE <clone-a@test>\r\nBODY <clone-b@test>\r\n"
            );

            stream
                .write_all(
                    b"220 1 <clone-a@test> article follows\r\nSubject: Clone\r\n\r\none\r\n.\r\n",
                )
                .await
                .unwrap();
            stream
                .write_all(b"222 1 <clone-b@test> body follows\r\ntwo\r\n.\r\n")
                .await
                .unwrap();
        });

        let connection = ClientConnection::connect(addr).await.unwrap();
        let clone = connection.clone();
        let (first, second) = tokio::join!(
            connection.article(MessageId::from_str_or_wrap("clone-a@test").unwrap()),
            clone.body(MessageId::from_str_or_wrap("clone-b@test").unwrap())
        );

        assert_eq!(first.unwrap().status().as_u16(), 220);
        assert_eq!(second.unwrap().status().as_u16(), 222);

        server.await.unwrap();
    }
}

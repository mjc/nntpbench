#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::future::poll_fn;
use std::io::{self, IoSlice, Read, Write};
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use crate::tls::KtlsWriteHalf;
use crate::tls::{ServerTlsStream, TlsAcceptor, connect_client_tls};
use arrayvec::ArrayVec;
use clap::{ArgAction, Parser, ValueEnum};
use md5::{Digest, Md5};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time;

use crate::terminator::{
    BoundedResponseLineStatus, DOT_TERMINATOR, ResponseLineStatus, append_dot_terminator,
    detect_bounded_response_line_end, detect_response_line_end_from, find_crlf_line_end,
    find_dot_terminated_block, strip_complete_crlf_line,
};
#[cfg(test)]
use crate::terminator::{
    find_dot_terminated_block_end, strip_dot_terminator_suffix, target_before_dot_terminator,
};

#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: CountingAllocator = CountingAllocator;

#[cfg(test)]
struct CountingAllocator;

#[cfg(test)]
static TEST_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
thread_local! {
    static COUNT_TEST_ALLOCATIONS: Cell<bool> = const { Cell::new(false) };
}

#[cfg(test)]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT_TEST_ALLOCATIONS.with(|enabled| {
            if enabled.get() {
                TEST_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNT_TEST_ALLOCATIONS.with(|enabled| {
            if enabled.get() {
                TEST_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

mod article_store;
pub mod client;
mod payload;
pub mod protocol;
pub mod terminator;
pub mod tls;
mod wan_sim;
pub use payload::PayloadMode;

use article_store::{ArticleStoreKey, open_article_response_into};
#[cfg(test)]
use article_store::{article_id_tree_path, message_id_tree_path};

pub use client::{
    ArticleValidation, Client, ClientConnection, ClientError, ClientOptions, OwnedArticle,
    OwnedArticleExchange, OwnedExchange, OwnedResponse,
};
pub use protocol::{
    Article, ArticleNumber, ArticleParseError, ArticleRef, ArticleSelector, ArticleTransfer,
    AuthInfoKind, AuthInfoValue, CapabilityEntry, CapabilityList, CommandCoordination, GroupName,
    HeaderIter, HeaderName, Headers, ListGroupRange, ListKind, MessageId, NntpDate, NntpTime,
    Request, RequestKind, RequestLine, StatusCode, Wildmat,
};
pub use tls::ClientTlsConfig;
use wan_sim::{BandwidthBucket, PacedWriter, SessionRng, pacing_chunk_bytes};

pub const CRLF: &[u8] = b"\r\n";
pub const TERMINATOR: &[u8] = b"\r\n.\r\n";
pub const GREETING: &[u8] = b"201 nntpbench mock server ready\r\n";
pub const MODE_READER_RESPONSE: &[u8] = b"201 posting not permitted\r\n";
pub const DATE_RESPONSE: &[u8] = b"111 20260602120000\r\n";
pub const LIST_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\nalt.test 0000000003 0000000001 y\r\nempty.test 0000000000 0000000000 y\r\n.\r\n";
const LIST_ACTIVE_COMP_ALT_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\nalt.test 0000000003 0000000001 y\r\n.\r\n";
const LIST_ACTIVE_COMP_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\n.\r\n";
const LIST_ACTIVE_ALT_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\nalt.test 0000000003 0000000001 y\r\n.\r\n";
const LIST_ACTIVE_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\nempty.test 0000000000 0000000000 y\r\n.\r\n";
const LIST_ACTIVE_COMP_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\nempty.test 0000000000 0000000000 y\r\n.\r\n";
const LIST_ACTIVE_ALT_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 list of newsgroups follows\r\nalt.test 0000000003 0000000001 y\r\nempty.test 0000000000 0000000000 y\r\n.\r\n";
const LIST_EMPTY_RESPONSE: &[u8] = b"215 list of newsgroups follows\r\n.\r\n";
pub const LIST_ACTIVE_TIMES_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust 1715904000 admin@nntpbench.local\r\nalt.test 1715907600 admin@nntpbench.local\r\nempty.test 1715911200 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_COMP_ALT_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust 1715904000 admin@nntpbench.local\r\nalt.test 1715907600 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_COMP_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust 1715904000 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_ALT_RESPONSE: &[u8] =
    b"215 information follows\r\nalt.test 1715907600 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\nempty.test 1715911200 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_COMP_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust 1715904000 admin@nntpbench.local\r\nempty.test 1715911200 admin@nntpbench.local\r\n.\r\n";
const LIST_ACTIVE_TIMES_ALT_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\nalt.test 1715907600 admin@nntpbench.local\r\nempty.test 1715911200 admin@nntpbench.local\r\n.\r\n";
const LIST_INFO_EMPTY_RESPONSE: &[u8] = b"215 information follows\r\n.\r\n";
pub const LIST_NEWSGROUPS_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust The Rust programming language\r\nalt.test Synthetic benchmark group\r\nempty.test Empty synthetic benchmark group\r\n.\r\n";
const LIST_NEWSGROUPS_COMP_ALT_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust The Rust programming language\r\nalt.test Synthetic benchmark group\r\n.\r\n";
const LIST_NEWSGROUPS_COMP_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust The Rust programming language\r\n.\r\n";
const LIST_NEWSGROUPS_ALT_RESPONSE: &[u8] =
    b"215 information follows\r\nalt.test Synthetic benchmark group\r\n.\r\n";
const LIST_NEWSGROUPS_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\nempty.test Empty synthetic benchmark group\r\n.\r\n";
const LIST_NEWSGROUPS_COMP_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\ncomp.lang.rust The Rust programming language\r\nempty.test Empty synthetic benchmark group\r\n.\r\n";
const LIST_NEWSGROUPS_ALT_EMPTY_GROUP_RESPONSE: &[u8] =
    b"215 information follows\r\nalt.test Synthetic benchmark group\r\nempty.test Empty synthetic benchmark group\r\n.\r\n";
pub const LIST_OVERVIEW_FMT_RESPONSE: &[u8] =
    b"215 Order of fields in overview database\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\n.\r\n";
pub const LIST_HEADERS_RESPONSE: &[u8] =
    b"215 headers supported\r\n:bytes\r\n:lines\r\nSubject\r\nFrom\r\nDate\r\nMessage-ID\r\nReferences\r\n.\r\n";
pub const LIST_DISTRIB_PATS_RESPONSE: &[u8] =
    b"215 distribution patterns\r\n1:*:world\r\n2:*.local:local\r\n.\r\n";
pub const GROUP_RESPONSE: &[u8] = b"211 3 1 3 alt.test\r\n";
const GROUP_COMP_RESPONSE: &[u8] = b"211 1 1 1 comp.lang.rust\r\n";
const GROUP_EMPTY_RESPONSE: &[u8] = b"211 0 0 0 empty.test\r\n";
pub const LISTGROUP_RESPONSE: &[u8] = b"211 3 1 3 alt.test\r\n1\r\n2\r\n3\r\n.\r\n";
const LISTGROUP_COMP_RESPONSE: &[u8] = b"211 1 1 1 comp.lang.rust\r\n1\r\n.\r\n";
const LISTGROUP_COMP_EMPTY_RESPONSE: &[u8] = b"211 1 1 1 comp.lang.rust\r\n.\r\n";
const LISTGROUP_EMPTY_GROUP_RESPONSE: &[u8] = b"211 0 0 0 empty.test\r\n.\r\n";
const LISTGROUP_EMPTY_RESPONSE: &[u8] = b"211 3 1 3 alt.test\r\n.\r\n";
const LISTGROUP_2_3_RESPONSE: &[u8] = b"211 3 1 3 alt.test\r\n2\r\n3\r\n.\r\n";
pub const LAST_RESPONSE: &[u8] =
    b"223 1 <prev@alt.test> article retrieved - request text separately\r\n";
pub const NEXT_RESPONSE: &[u8] =
    b"223 2 <next@alt.test> article retrieved - request text separately\r\n";
const NAVIGATION_ARTICLE_2_RESPONSE: &[u8] =
    b"223 2 <article.2@alt.test> article retrieved - request text separately\r\n";
const NAVIGATION_ARTICLE_3_RESPONSE: &[u8] =
    b"223 3 <article.3@alt.test> article retrieved - request text separately\r\n";
pub const NEWGROUPS_RESPONSE: &[u8] =
    b"231 list of new newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\nalt.test 0000000003 0000000001 y\r\nempty.test 0000000000 0000000000 y\r\n.\r\n";
const NEWGROUPS_EMPTY_RESPONSE: &[u8] = b"231 list of new newsgroups follows\r\n.\r\n";
pub const NEWNEWS_RESPONSE: &[u8] =
    b"230 list of new articles follows\r\n<one@alt.test>\r\n<two@alt.test>\r\n.\r\n";
const NEWNEWS_EMPTY_RESPONSE: &[u8] = b"230 list of new articles follows\r\n.\r\n";
pub const POST_RESPONSE: &[u8] = b"340 send article to be posted\r\n";
pub const IHAVE_RESPONSE: &[u8] = b"335 send article to be transferred\r\n";
pub const CHECK_RESPONSE: &[u8] = b"238 <check@test> send article to be transferred\r\n";
pub const TAKETHIS_RESPONSE: &[u8] = b"239 <take@test> article transferred ok\r\n";
pub const AUTHINFO_USER_RESPONSE: &[u8] = b"381 more authentication information required\r\n";
pub const AUTHINFO_RESPONSE: &[u8] = b"281 authentication accepted\r\n";
pub const STARTTLS_RESPONSE: &[u8] = b"382 continue with TLS negotiation\r\n";
pub const OVER_RESPONSE: &[u8] = b"224 Overview information follows\r\n1\tSubject one\tone@example.com\tFri, 16 May 2026 12:00:00 +0000\t<one@example.com>\t\t123\t4\r\n.\r\n";
const OVER_MESSAGE_ID_RESPONSE: &[u8] = b"224 Overview information follows\r\n0\tSubject one\tone@example.com\tFri, 16 May 2026 12:00:00 +0000\t<one@example.com>\t\t123\t4\r\n.\r\n";
const OVER_2_RESPONSE: &[u8] = b"224 Overview information follows\r\n2\tSubject two\ttwo@example.com\tFri, 16 May 2026 12:00:01 +0000\t<two@example.com>\t<ref@example.com>\t456\t8\r\n.\r\n";
const OVER_3_RESPONSE: &[u8] = b"224 Overview information follows\r\n3\tSubject three\tthree@example.com\tFri, 16 May 2026 12:00:02 +0000\t<three@example.com>\t<two@example.com>\t789\t12\r\n.\r\n";
const OVER_2_PLUS_RESPONSE: &[u8] = b"224 Overview information follows\r\n2\tSubject two\ttwo@example.com\tFri, 16 May 2026 12:00:01 +0000\t<two@example.com>\t<ref@example.com>\t456\t8\r\n3\tSubject three\tthree@example.com\tFri, 16 May 2026 12:00:02 +0000\t<three@example.com>\t<two@example.com>\t789\t12\r\n.\r\n";
const OVER_RANGE_RESPONSE: &[u8] = b"224 Overview information follows\r\n1\tSubject one\tone@example.com\tFri, 16 May 2026 12:00:00 +0000\t<one@example.com>\t\t123\t4\r\n2\tSubject two\ttwo@example.com\tFri, 16 May 2026 12:00:01 +0000\t<two@example.com>\t<ref@example.com>\t456\t8\r\n.\r\n";
const OVER_ALL_RESPONSE: &[u8] = b"224 Overview information follows\r\n1\tSubject one\tone@example.com\tFri, 16 May 2026 12:00:00 +0000\t<one@example.com>\t\t123\t4\r\n2\tSubject two\ttwo@example.com\tFri, 16 May 2026 12:00:01 +0000\t<two@example.com>\t<ref@example.com>\t456\t8\r\n3\tSubject three\tthree@example.com\tFri, 16 May 2026 12:00:02 +0000\t<three@example.com>\t<two@example.com>\t789\t12\r\n.\r\n";
pub const XOVER_RESPONSE: &[u8] = OVER_RANGE_RESPONSE;
pub const HDR_RESPONSE: &[u8] = b"225 headers follow\r\n1 example one\r\n2 example two\r\n.\r\n";
const HDR_SUBJECT_MESSAGE_ID_RESPONSE: &[u8] = b"225 headers follow\r\n0 example one\r\n.\r\n";
const HDR_SUBJECT_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 example one\r\n.\r\n";
const HDR_SUBJECT_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 example two\r\n.\r\n";
const HDR_SUBJECT_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 example three\r\n.\r\n";
const HDR_SUBJECT_2_PLUS_RESPONSE: &[u8] =
    b"225 headers follow\r\n2 example two\r\n3 example three\r\n.\r\n";
const HDR_FROM_RESPONSE: &[u8] =
    b"225 headers follow\r\n1 one@example.com\r\n2 two@example.com\r\n.\r\n";
const HDR_FROM_MESSAGE_ID_RESPONSE: &[u8] = b"225 headers follow\r\n0 one@example.com\r\n.\r\n";
const HDR_FROM_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 one@example.com\r\n.\r\n";
const HDR_FROM_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 two@example.com\r\n.\r\n";
const HDR_FROM_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 three@example.com\r\n.\r\n";
const HDR_FROM_2_PLUS_RESPONSE: &[u8] =
    b"225 headers follow\r\n2 two@example.com\r\n3 three@example.com\r\n.\r\n";
const HDR_DATE_RESPONSE: &[u8] = b"225 headers follow\r\n1 Fri, 16 May 2026 12:00:00 +0000\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n.\r\n";
const HDR_DATE_MESSAGE_ID_RESPONSE: &[u8] =
    b"225 headers follow\r\n0 Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
const HDR_DATE_1_RESPONSE: &[u8] =
    b"225 headers follow\r\n1 Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
const HDR_DATE_2_RESPONSE: &[u8] =
    b"225 headers follow\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n.\r\n";
const HDR_DATE_3_RESPONSE: &[u8] =
    b"225 headers follow\r\n3 Fri, 16 May 2026 12:00:02 +0000\r\n.\r\n";
const HDR_DATE_2_PLUS_RESPONSE: &[u8] = b"225 headers follow\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n3 Fri, 16 May 2026 12:00:02 +0000\r\n.\r\n";
const HDR_REFERENCES_RESPONSE: &[u8] = b"225 headers follow\r\n1 \r\n2 <ref@example.com>\r\n.\r\n";
const HDR_REFERENCES_MESSAGE_ID_RESPONSE: &[u8] = b"225 headers follow\r\n0 \r\n.\r\n";
const HDR_REFERENCES_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 \r\n.\r\n";
const HDR_REFERENCES_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 <ref@example.com>\r\n.\r\n";
const HDR_REFERENCES_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 <two@example.com>\r\n.\r\n";
const HDR_REFERENCES_2_PLUS_RESPONSE: &[u8] =
    b"225 headers follow\r\n2 <ref@example.com>\r\n3 <two@example.com>\r\n.\r\n";
pub const XHDR_RESPONSE: &[u8] = b"221 headers follow\r\n1 example one\r\n2 example two\r\n.\r\n";
const XHDR_SUBJECT_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> example one\r\n.\r\n";
const XHDR_SUBJECT_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 example one\r\n.\r\n";
const XHDR_SUBJECT_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 example two\r\n.\r\n";
const XHDR_SUBJECT_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 example three\r\n.\r\n";
const XHDR_SUBJECT_2_PLUS_RESPONSE: &[u8] =
    b"221 headers follow\r\n2 example two\r\n3 example three\r\n.\r\n";
const XHDR_FROM_RESPONSE: &[u8] =
    b"221 headers follow\r\n1 one@example.com\r\n2 two@example.com\r\n.\r\n";
const XHDR_FROM_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> one@example.com\r\n.\r\n";
const XHDR_FROM_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 one@example.com\r\n.\r\n";
const XHDR_FROM_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 two@example.com\r\n.\r\n";
const XHDR_FROM_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 three@example.com\r\n.\r\n";
const XHDR_FROM_2_PLUS_RESPONSE: &[u8] =
    b"221 headers follow\r\n2 two@example.com\r\n3 three@example.com\r\n.\r\n";
const XHDR_DATE_RESPONSE: &[u8] = b"221 headers follow\r\n1 Fri, 16 May 2026 12:00:00 +0000\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n.\r\n";
const XHDR_DATE_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
const XHDR_DATE_1_RESPONSE: &[u8] =
    b"221 headers follow\r\n1 Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
const XHDR_DATE_2_RESPONSE: &[u8] =
    b"221 headers follow\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n.\r\n";
const XHDR_DATE_3_RESPONSE: &[u8] =
    b"221 headers follow\r\n3 Fri, 16 May 2026 12:00:02 +0000\r\n.\r\n";
const XHDR_DATE_2_PLUS_RESPONSE: &[u8] = b"221 headers follow\r\n2 Fri, 16 May 2026 12:00:01 +0000\r\n3 Fri, 16 May 2026 12:00:02 +0000\r\n.\r\n";
const XHDR_REFERENCES_RESPONSE: &[u8] = b"221 headers follow\r\n1 \r\n2 <ref@example.com>\r\n.\r\n";
const XHDR_REFERENCES_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> \r\n.\r\n";
const XHDR_REFERENCES_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 \r\n.\r\n";
const XHDR_REFERENCES_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 <ref@example.com>\r\n.\r\n";
const XHDR_REFERENCES_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 <two@example.com>\r\n.\r\n";
const XHDR_REFERENCES_2_PLUS_RESPONSE: &[u8] =
    b"221 headers follow\r\n2 <ref@example.com>\r\n3 <two@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_RESPONSE: &[u8] =
    b"225 headers follow\r\n1 <one@example.com>\r\n2 <two@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_MESSAGE_ID_RESPONSE: &[u8] =
    b"225 headers follow\r\n0 <one@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 <one@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 <two@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 <three@example.com>\r\n.\r\n";
const HDR_MESSAGE_ID_2_PLUS_RESPONSE: &[u8] =
    b"225 headers follow\r\n2 <two@example.com>\r\n3 <three@example.com>\r\n.\r\n";
const HDR_BYTES_RESPONSE: &[u8] = b"225 headers follow\r\n1 123\r\n2 456\r\n.\r\n";
const HDR_BYTES_MESSAGE_ID_RESPONSE: &[u8] = b"225 headers follow\r\n0 123\r\n.\r\n";
const HDR_BYTES_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 123\r\n.\r\n";
const HDR_BYTES_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 456\r\n.\r\n";
const HDR_BYTES_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 789\r\n.\r\n";
const HDR_BYTES_2_PLUS_RESPONSE: &[u8] = b"225 headers follow\r\n2 456\r\n3 789\r\n.\r\n";
const HDR_LINES_RESPONSE: &[u8] = b"225 headers follow\r\n1 4\r\n2 8\r\n.\r\n";
const HDR_LINES_MESSAGE_ID_RESPONSE: &[u8] = b"225 headers follow\r\n0 4\r\n.\r\n";
const HDR_LINES_1_RESPONSE: &[u8] = b"225 headers follow\r\n1 4\r\n.\r\n";
const HDR_LINES_2_RESPONSE: &[u8] = b"225 headers follow\r\n2 8\r\n.\r\n";
const HDR_LINES_3_RESPONSE: &[u8] = b"225 headers follow\r\n3 12\r\n.\r\n";
const HDR_LINES_2_PLUS_RESPONSE: &[u8] = b"225 headers follow\r\n2 8\r\n3 12\r\n.\r\n";
const XHDR_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n1 <one@example.com>\r\n2 <two@example.com>\r\n.\r\n";
const XHDR_MESSAGE_ID_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> <one@example.com>\r\n.\r\n";
const XHDR_MESSAGE_ID_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 <one@example.com>\r\n.\r\n";
const XHDR_MESSAGE_ID_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 <two@example.com>\r\n.\r\n";
const XHDR_MESSAGE_ID_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 <three@example.com>\r\n.\r\n";
const XHDR_MESSAGE_ID_2_PLUS_RESPONSE: &[u8] =
    b"221 headers follow\r\n2 <two@example.com>\r\n3 <three@example.com>\r\n.\r\n";
const XHDR_BYTES_RESPONSE: &[u8] = b"221 headers follow\r\n1 123\r\n2 456\r\n.\r\n";
const XHDR_BYTES_MESSAGE_ID_RESPONSE: &[u8] =
    b"221 headers follow\r\n<one@example.com> 123\r\n.\r\n";
const XHDR_BYTES_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 123\r\n.\r\n";
const XHDR_BYTES_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 456\r\n.\r\n";
const XHDR_BYTES_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 789\r\n.\r\n";
const XHDR_BYTES_2_PLUS_RESPONSE: &[u8] = b"221 headers follow\r\n2 456\r\n3 789\r\n.\r\n";
const XHDR_LINES_RESPONSE: &[u8] = b"221 headers follow\r\n1 4\r\n2 8\r\n.\r\n";
const XHDR_LINES_MESSAGE_ID_RESPONSE: &[u8] = b"221 headers follow\r\n<one@example.com> 4\r\n.\r\n";
const XHDR_LINES_1_RESPONSE: &[u8] = b"221 headers follow\r\n1 4\r\n.\r\n";
const XHDR_LINES_2_RESPONSE: &[u8] = b"221 headers follow\r\n2 8\r\n.\r\n";
const XHDR_LINES_3_RESPONSE: &[u8] = b"221 headers follow\r\n3 12\r\n.\r\n";
const XHDR_LINES_2_PLUS_RESPONSE: &[u8] = b"221 headers follow\r\n2 8\r\n3 12\r\n.\r\n";
pub const HEAD_RESPONSE: &[u8] = b"221 1 <article.1@nntpbench.local> article retrieved\r\nPath: nntpbench.local!mock\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.binaries.bench\r\nSubject: nntpbench synthetic article\r\nMessage-ID: <article.1@nntpbench.local>\r\nDate: Fri, 15 May 2026 00:00:00 +0000\r\n.\r\n";
pub const STAT_RESPONSE: &[u8] = b"223 1 <article.1@nntpbench.local> article retrieved\r\n";
pub const HELP_RESPONSE: &[u8] =
    b"100 help text follows\r\nARTICLE\r\nBODY\r\nCAPABILITIES\r\nDATE\r\nGROUP\r\nHDR\r\nHEAD\r\nHELP\r\nLAST\r\nLIST\r\nLISTGROUP\r\nMODE READER\r\nNEWGROUPS\r\nNEWNEWS\r\nNEXT\r\nOVER\r\nQUIT\r\nSTAT\r\nXHDR\r\nXOVER\r\n.\r\n";
pub const CAPABILITIES_RESPONSE: &[u8] =
    b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nLIST ACTIVE ACTIVE.TIMES DISTRIB.PATS NEWSGROUPS OVERVIEW.FMT HEADERS\r\nOVER MSGID\r\nHDR\r\nNEWNEWS\r\n.\r\n";
pub const QUIT_RESPONSE: &[u8] = b"205 closing connection\r\n";
pub const ARTICLE_NOT_FOUND_RESPONSE: &[u8] = b"430 no article with that number\r\n";
const BODY_RESPONSE_PREFIX: &[u8] = b"222 1 <article.1@nntpbench.local> body follows\r\n";
const ARTICLE_RESPONSE_PREFIX: &[u8] = b"220 1 <article.1@nntpbench.local> article follows\r\nPath: nntpbench.local!mock\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.binaries.bench\r\nSubject: nntpbench synthetic article\r\nMessage-ID: <article.1@nntpbench.local>\r\nDate: Fri, 15 May 2026 00:00:00 +0000\r\n\r\n";
const ARTICLE_RESPONSE_HEADER_EXTRA_CAPACITY: usize = 256;
const MAX_COMMAND_LINE_BYTES: usize = protocol::MAX_AUTHINFO_SASL_COMMAND_LINE_BYTES;
const MAX_SERVER_PIPELINE_DEPTH: usize = 1024;
const SERVER_READER_CAPACITY: usize = 8 * 1024;
const CLIENT_READER_CAPACITY: usize = 256 * 1024;
const DEFAULT_MAX_LOAD_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MIN_LOAD_READ_SPARE_BYTES: usize = 256;
const LOAD_STATS_FLUSH_COMMANDS: u64 = 1024;
const MAX_BATCHED_ARTICLE_RESPONSES: usize = 8;
const MAX_BATCHED_ARTICLE_RESPONSE_SLICES: usize = MAX_BATCHED_ARTICLE_RESPONSES * 3;
const MAX_BATCHED_ARTICLE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_PENDING_WRITE_BYTES: usize = 64 * 1024;
const DEFAULT_PENDING_WRITE_POOL_BUFFERS: usize = 4096;
const GENERATED_RESPONSE_EXTRA_CAPACITY: usize = MAX_COMMAND_LINE_BYTES + 512;
const MAX_LATENCY_HISTOGRAM_BINS: usize = 1_000_000;
const DEFAULT_LATENCY_RANGE_MS: u64 = 60_000;
const DEFAULT_LATENCY_PRECISION_US: u64 = 1_000;

#[derive(Debug, Clone)]
struct LatencyHistogram {
    precision: Duration,
    bins: Box<[u64]>,
    samples: u64,
    overflow: u64,
}

impl LatencyHistogram {
    fn new(range: Duration, precision: Duration) -> io::Result<Self> {
        if range.is_zero() || precision.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "latency range and precision must be non-zero",
            ));
        }
        let bin_count = range.as_nanos().div_ceil(precision.as_nanos());
        let bin_count = usize::try_from(bin_count).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "latency histogram is too large",
            )
        })?;
        if bin_count == 0 || bin_count > MAX_LATENCY_HISTOGRAM_BINS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "latency histogram exceeds configured bin limit",
            ));
        }
        Ok(Self {
            precision,
            bins: vec![0; bin_count].into_boxed_slice(),
            samples: 0,
            overflow: 0,
        })
    }

    fn record(&mut self, elapsed: Duration) {
        self.samples = self.samples.saturating_add(1);
        let index = elapsed.as_nanos() / self.precision.as_nanos();
        let Ok(index) = usize::try_from(index) else {
            self.overflow = self.overflow.saturating_add(1);
            return;
        };
        let Some(bin) = self.bins.get_mut(index) else {
            self.overflow = self.overflow.saturating_add(1);
            return;
        };
        *bin = bin.saturating_add(1);
    }

    #[cfg(test)]
    #[must_use]
    fn bin_count(&self) -> usize {
        self.bins.len()
    }

    #[cfg(test)]
    #[must_use]
    fn sample_count(&self) -> u64 {
        self.samples
    }

    #[cfg(test)]
    #[must_use]
    fn overflow_count(&self) -> u64 {
        self.overflow
    }

    #[must_use]
    fn percentile(&self, quantile: f64) -> Option<Duration> {
        if self.samples == 0 || !(0.0..=1.0).contains(&quantile) {
            return None;
        }
        let rank = ((self.samples as f64) * quantile).ceil().max(1.0) as u64;
        let mut seen = 0_u64;
        for (index, count) in self.bins.iter().copied().enumerate() {
            seen = seen.saturating_add(count);
            if seen >= rank {
                return Some(self.precision.saturating_mul(index as u32));
            }
        }
        (self.overflow != 0).then_some(self.precision.saturating_mul(self.bins.len() as u32))
    }
    fn merge(&mut self, other: Self) {
        debug_assert_eq!(self.precision, other.precision);
        debug_assert_eq!(self.bins.len(), other.bins.len());
        self.samples = self.samples.saturating_add(other.samples);
        self.overflow = self.overflow.saturating_add(other.overflow);
        for (bin, other_bin) in self.bins.iter_mut().zip(other.bins) {
            *bin = bin.saturating_add(other_bin);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OfferedLoadSchedule {
    started: Instant,
    interval: Duration,
}

impl OfferedLoadSchedule {
    fn new(rate: f64, started: Instant) -> io::Result<Self> {
        if !rate.is_finite() || rate <= 0.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offered rate must be finite and greater than zero",
            ));
        }
        let interval_secs = 1.0 / rate;
        if !interval_secs.is_finite() || interval_secs > Duration::MAX.as_secs_f64() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offered rate is too low for timer range",
            ));
        }
        let interval = Duration::from_secs_f64(interval_secs);
        if interval.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "offered rate is too high for timer precision",
            ));
        }
        Ok(Self { started, interval })
    }

    #[cfg(test)]
    #[must_use]
    fn interval(self) -> Duration {
        self.interval
    }

    #[must_use]
    fn deadline(self, request_index: u64) -> Instant {
        self.started
            .checked_add(self.interval.saturating_mul(request_index as u32))
            .unwrap_or(self.started)
    }

    #[must_use]
    fn due_count(self, now: Instant) -> u64 {
        let Some(elapsed) = now.checked_duration_since(self.started) else {
            return 0;
        };
        (elapsed.as_nanos() / self.interval.as_nanos())
            .saturating_add(1)
            .try_into()
            .unwrap_or(u64::MAX)
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
const HIGH_THROUGHPUT_SOCKET_BUFFER: usize = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const DEFAULT_SOCKET_BUFFER: usize = 1024 * 1024;
#[cfg(not(target_os = "macos"))]
const DEFAULT_SOCKET_BUFFER: usize = HIGH_THROUGHPUT_SOCKET_BUFFER;
const TCP_LINGER_TIMEOUT: Duration = Duration::from_secs(5);
const FAR_FUTURE_DATETIME_KEY: u64 = 99_991_231_235_959;
#[cfg(target_os = "linux")]
const TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

fn current_date_response() -> [u8; 20] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    date_response_for_unix_seconds(now)
}

fn date_response_for_unix_seconds(seconds: u64) -> [u8; 20] {
    let days = (seconds / 86_400) as i64;
    let seconds_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_unix_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    let mut response = *b"111 00000000000000\r\n";
    write_four_digits(&mut response[4..8], year as u32);
    write_two_digits(&mut response[8..10], month);
    write_two_digits(&mut response[10..12], day);
    write_two_digits(&mut response[12..14], hour as u32);
    write_two_digits(&mut response[14..16], minute as u32);
    write_two_digits(&mut response[16..18], second as u32);
    response
}

fn current_utc_year() -> u16 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let days = (now / 86_400) as i64;
    let (year, _, _) = civil_from_unix_days(days);
    year as u16
}

fn civil_from_unix_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

fn write_four_digits(output: &mut [u8], value: u32) {
    output[0] = b'0' + ((value / 1_000) % 10) as u8;
    output[1] = b'0' + ((value / 100) % 10) as u8;
    output[2] = b'0' + ((value / 10) % 10) as u8;
    output[3] = b'0' + (value % 10) as u8;
}

fn write_two_digits(output: &mut [u8], value: u32) {
    output[0] = b'0' + ((value / 10) % 10) as u8;
    output[1] = b'0' + (value % 10) as u8;
}
#[cfg(target_os = "linux")]
const TOS_THROUGHPUT: u32 = 0x08;

#[derive(Debug, Parser, Clone)]
pub struct ServerArgs {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:1199")]
    pub listen: SocketAddr,

    /// Decoded yEnc payload bytes, or approximate BODY response wire bytes in plain mode.
    #[arg(long, default_value_t = 64 * 1024)]
    pub body_bytes: usize,

    /// Decoded yEnc payload bytes, or approximate ARTICLE response wire bytes in plain mode.
    #[arg(long, default_value_t = 68 * 1024)]
    pub article_bytes: usize,

    /// Payload generated for ARTICLE and BODY responses.
    #[arg(long, value_enum, default_value_t = PayloadMode::Yenc)]
    pub payload_mode: PayloadMode,

    /// Directory tree containing complete ARTICLE response frames keyed by ARTICLE selector.
    #[arg(long)]
    pub article_dir: Option<PathBuf>,

    /// Maximum concurrent accepted sessions.
    #[arg(long, default_value_t = 4096)]
    pub max_connections: usize,

    /// Tokio runtime worker threads. Use 1 for the current-thread runtime.
    #[arg(long, default_value_t = 1)]
    pub threads: usize,

    /// Maximum complete commands consumed from one pipelined read batch.
    #[arg(long, default_value_t = MAX_SERVER_PIPELINE_DEPTH)]
    pub max_pipeline_depth: usize,

    /// Listen backlog passed to the OS.
    #[arg(long, default_value_t = 8192)]
    pub backlog: i32,

    /// Enable SO_REUSEPORT on Unix for accept sharding across server processes.
    #[arg(long, default_value_t = false)]
    pub reuse_port: bool,

    /// Set TCP_NODELAY on accepted sockets.
    #[arg(long, default_value_t = true)]
    pub nodelay: bool,

    /// Socket receive buffer size for accepted sockets. Use 0 to leave the OS default.
    #[arg(long, default_value_t = DEFAULT_SOCKET_BUFFER)]
    pub socket_recv_buffer: usize,

    /// Socket send buffer size for accepted sockets. Use 0 to leave the OS default.
    #[arg(long, default_value_t = DEFAULT_SOCKET_BUFFER)]
    pub socket_send_buffer: usize,

    /// Print benchmark statistics at this interval. Use 0 to disable periodic output.
    #[arg(long, default_value_t = 1)]
    pub stats_interval_secs: u64,

    /// Flush after each response.
    #[arg(long, default_value_t = false)]
    pub flush: bool,

    /// Per-session pending write buffer used to coalesce small generated response chunks.
    #[arg(long, default_value_t = DEFAULT_PENDING_WRITE_BYTES)]
    pub pending_write_bytes: usize,

    /// Print one machine-readable server manifest on graceful shutdown.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// PEM certificate chain path for pure-Rust TLS (rustls + ring).
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// PEM private key path for pure-Rust TLS (rustls + ring).
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Generate an in-memory self-signed localhost TLS certificate.
    #[arg(long, default_value_t = false)]
    pub tls_self_signed: bool,

    /// Per-batch response delay in milliseconds before sending response bytes.
    #[arg(long, default_value_t = 0)]
    pub latency_ms: u64,

    /// Random additional per-response latency jitter in milliseconds (0..=jitter).
    #[arg(long, default_value_t = 0)]
    pub latency_jitter_ms: u64,

    /// Aggregate server egress rate cap in Mbps.
    #[arg(long)]
    pub max_mbps: Option<f64>,

    /// Per-connection egress rate cap in Mbps.
    #[arg(long)]
    pub per_conn_mbps: Option<f64>,

    /// Probability in 0.0..=1.0 of returning 430 No such article for ARTICLE/BODY/HEAD/STAT.
    #[arg(long, default_value_t = 0.0)]
    pub miss_rate: f64,
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::string::string_regex;

    fn message_id_strategy() -> BoxedStrategy<String> {
        (
            string_regex("[A-Za-z0-9][A-Za-z0-9_-]{0,7}").unwrap(),
            string_regex("[A-Za-z0-9][A-Za-z0-9_-]{0,7}").unwrap(),
        )
            .prop_map(|(local, domain)| format!("<{local}@{domain}.test>"))
            .boxed()
    }

    fn segment_set_strategy() -> BoxedStrategy<SegmentSet> {
        vec(message_id_strategy(), 1..=4)
            .prop_map(|ids| {
                let declared_sizes = vec![0; ids.len()];
                SegmentSet {
                    ids: ids
                        .into_iter()
                        .map(|id| MessageId::from_shared(Arc::<str>::from(id)).unwrap())
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                    declared_sizes: declared_sizes.into_boxed_slice(),
                }
            })
            .boxed()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn client_request_for_command_uses_numeric_selectors_for_nonzero_synthetic_ids(
            command_id in 1_u64..=10_000,
            mix in prop_oneof![
                Just(ClientCommandMix::Article),
                Just(ClientCommandMix::Body),
                Just(ClientCommandMix::Stat),
                Just(ClientCommandMix::Mixed),
                Just(ClientCommandMix::Alternate),
            ],
        ) {
            let request = client_request_for_command(command_id, 0, mix, true, None, 0, 1).unwrap();
            let expected_kind = client_command_kind(command_id, mix);

            match expected_kind {
                ClientCommandMix::Article => {
                    prop_assert_eq!(request.kind(), RequestKind::Article);
                    prop_assert_eq!(request.article_ref(), Some(&ArticleRef::Number(command_id)));
                }
                ClientCommandMix::Body => {
                    prop_assert_eq!(request.kind(), RequestKind::Body);
                    prop_assert_eq!(request.article_ref(), Some(&ArticleRef::Number(command_id)));
                }
                ClientCommandMix::Stat => {
                    prop_assert_eq!(request.kind(), RequestKind::Stat);
                    prop_assert_eq!(request.article_ref(), Some(&ArticleRef::Number(command_id)));
                }
                ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
                    unreachable!("client_command_kind should normalize command mixes")
                }
            }
            prop_assert!(request.message_id().is_none());
        }

        #[test]
        fn client_request_for_command_uses_message_ids_for_zero_and_segment_inputs(
            mix in prop_oneof![
                Just(ClientCommandMix::Article),
                Just(ClientCommandMix::Body),
                Just(ClientCommandMix::Stat),
                Just(ClientCommandMix::Mixed),
                Just(ClientCommandMix::Alternate),
            ],
            request_index in 0_u64..32,
            client_index in 0_usize..4,
            total_clients in 1_usize..4,
            segments in segment_set_strategy(),
        ) {
            let zero_request =
                client_request_for_command(0, request_index, mix, false, None, client_index, total_clients).unwrap();
            prop_assert!(zero_request.message_id().is_some());
            prop_assert_eq!(zero_request.message_id().unwrap().as_str(), "<bench.0@nntpbench.local>");

            let segmented = client_request_for_command(
                17,
                request_index,
                mix,
                false,
                Some(&segments),
                client_index,
                total_clients,
            )
            .unwrap();
            let expected = segment_for_request(&segments, client_index, total_clients, request_index);
            prop_assert_eq!(segmented.message_id().unwrap().as_str(), expected.as_str());
        }

        #[test]
        fn disjoint_workload_split_matches_single_process(
            start_id in 0_u64..10_000,
            total_clients in 1_usize..8,
            requests in 1_usize..16,
            split in 0_usize..8,
        ) {
            let split = split.min(total_clients);
            let single_process: Vec<_> = (0..total_clients)
                .flat_map(|client_index| {
                    (0..requests).map(move |request_index| {
                        synthetic_request_id(
                            start_id,
                            client_index,
                            request_index as u64,
                            total_clients,
                            LoadWorkloadPolicy::Disjoint,
                        )
                    })
                })
                .collect();
            let split_processes: Vec<_> = (0..split)
                .chain(split..total_clients)
                .flat_map(|client_index| {
                    (0..requests).map(move |request_index| {
                        synthetic_request_id(
                            start_id,
                            client_index,
                            request_index as u64,
                            total_clients,
                            LoadWorkloadPolicy::Disjoint,
                        )
                    })
                })
                .collect();

            prop_assert_eq!(split_processes, single_process);
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
pub async fn run_server(args: ServerArgs) -> io::Result<()> {
    let started = Instant::now();
    let start_cpu_ticks = process_cpu_ticks();
    let json = args.json;
    wan_sim::validate_wan_args(args.max_mbps, args.per_conn_mbps, args.miss_rate)?;
    let tls_acceptor = tls::build_server_tls_acceptor(
        args.listen,
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        args.tls_self_signed,
    )?;
    let listener = bind_listener(args.listen, args.backlog, args.reuse_port)?;
    let local_addr = listener.local_addr()?;
    let config = Arc::new(ServerConfig::try_from_bound_args(args, local_addr)?);
    let stats = Arc::new(Stats::new());
    let limiter = Arc::new(Semaphore::new(config.max_connections));

    eprintln!(
        "nntpbench server listening on {local_addr} body_bytes={} article_bytes={} max_connections={} tls={} latency_ms={} latency_jitter_ms={} max_mbps={:?} per_conn_mbps={:?} miss_rate={}",
        config.body_bytes,
        config.article_bytes,
        config.max_connections,
        tls_acceptor.is_some(),
        config.latency_ms,
        config.latency_jitter_ms,
        config.max_mbps,
        config.per_conn_mbps,
        config.miss_rate,
    );

    if config.stats_interval != Duration::ZERO {
        tokio::spawn(report_stats(stats.clone(), config.stats_interval));
    }

    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, peer_addr) = result?;
                optimize_server_socket(&stream, &config)?;
                let Ok(permit) = limiter.clone().try_acquire_owned() else {
                    stats.refused_connections.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                stats.accepted_connections.fetch_add(1, Ordering::Relaxed);
                stats.active_connections.fetch_add(1, Ordering::Relaxed);

                let conn_config = config.clone();
                let conn_stats = stats.clone();
                if let Some(acceptor) = tls_acceptor.clone() {
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = serve_tls_session(
                            stream,
                            peer_addr,
                            acceptor,
                            conn_config,
                            conn_stats.clone(),
                        )
                        .await
                        {
                            conn_stats.errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!("session {peer_addr} error: {err}");
                        }
                        conn_stats
                            .active_connections
                            .fetch_sub(1, Ordering::Relaxed);
                    });
                } else {
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) =
                            serve_session(stream, peer_addr, conn_config, conn_stats.clone()).await
                        {
                            conn_stats.errors.fetch_add(1, Ordering::Relaxed);
                            eprintln!("session {peer_addr} error: {err}");
                        }
                        conn_stats
                            .active_connections
                            .fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
            shutdown = tokio::signal::ctrl_c() => {
                shutdown?;
                eprintln!("shutdown requested");
                if json {
                    println!(
                        "{}",
                        render_server_manifest(
                            &config,
                            stats.snapshot(),
                            started.elapsed(),
                            cpu_seconds_since(start_cpu_ticks),
                            process_rss_kib(),
                        )
                    );
                } else {
                    stats.print_snapshot("final");
                }
                return Ok(());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClientCommandMix {
    Article,
    Body,
    /// Request single-line article status responses.
    Stat,
    Alternate,
    /// Cycle ARTICLE, BODY, and STAT on each connection.
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LoadWorkloadPolicy {
    /// Give each client a disjoint synthetic stream.
    Disjoint,
    /// Repeat one shared synthetic sequence across all clients.
    Shared,
    /// Repeat one synthetic article on every request.
    Repeat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LoadVerificationPolicy {
    /// Do not verify response identity beyond framing.
    None,
    /// Verify the first response and every 100th response thereafter.
    Sampled,
    /// Verify every response against its requested Message-ID.
    Full,
}

impl LoadVerificationPolicy {
    #[must_use]
    fn verifies(self, request_index: u64) -> bool {
        match self {
            Self::None => false,
            Self::Sampled => request_index.is_multiple_of(100),
            Self::Full => true,
        }
    }
}

#[must_use]
fn synthetic_request_id(
    start_id: u64,
    client_index: usize,
    request_index: u64,
    total_clients: usize,
    policy: LoadWorkloadPolicy,
) -> u64 {
    match policy {
        LoadWorkloadPolicy::Disjoint => start_id
            .wrapping_add(client_index as u64)
            .wrapping_add(request_index.wrapping_mul(total_clients as u64)),
        LoadWorkloadPolicy::Shared => start_id.wrapping_add(request_index),
        LoadWorkloadPolicy::Repeat => start_id,
    }
}

#[derive(Debug, Parser, Clone)]
pub struct FetchArgs {
    /// Address to connect to.
    #[arg(long, default_value = "127.0.0.1:1199")]
    pub connect: SocketAddr,

    /// Request kind to send.
    #[arg(long, value_enum)]
    pub request: Option<FetchRequestKind>,

    /// Message-ID to request for ARTICLE/BODY/HEAD/STAT. Bare IDs are wrapped in angle brackets.
    #[arg(long)]
    pub message_id: Option<String>,

    /// Article body for POST, IHAVE, and TAKETHIS requests.
    #[arg(long)]
    pub article_body: Option<String>,

    /// Article file for POST, IHAVE, and TAKETHIS. The file is sent only after POST 340 or IHAVE 335.
    #[arg(long)]
    pub article_file: Option<PathBuf>,

    /// Keyword argument for a one-shot CAPABILITIES request.
    #[arg(long)]
    pub capability: Option<String>,

    /// Reader commands to run on one connection, one command per line.
    ///
    /// Blank lines and lines starting with `#` are ignored. `POST-ARTICLE path`
    /// and `IHAVE-ARTICLE message-id path` send the file only after 340 or 335.
    /// A bare `POST` or `IHAVE` line is rejected. `STARTTLS`, `AUTHINFO SASL`,
    /// and `MODE STREAM` are rejected. `AUTHINFO USER` and `AUTHINFO PASS`
    /// keep the value text after the keyword, including spaces inside it.
    #[arg(long)]
    pub session: Option<PathBuf>,

    /// AUTHINFO value for AUTHINFO USER/PASS requests.
    #[arg(long)]
    pub auth_value: Option<String>,

    /// Header name for HDR/XHDR requests.
    #[arg(long)]
    pub header: Option<String>,

    /// Group name for GROUP/LISTGROUP requests.
    #[arg(long)]
    pub group: Option<String>,

    /// Wildmat pattern for NEWNEWS and LIST ACTIVE/ACTIVE.TIMES/NEWSGROUPS requests.
    #[arg(long)]
    pub wildmat: Option<String>,

    /// NNTP date for NEWGROUPS/NEWNEWS, in YYMMDD or YYYYMMDD form.
    #[arg(long)]
    pub date: Option<String>,

    /// NNTP time for NEWGROUPS/NEWNEWS, in HHMMSS form.
    #[arg(long)]
    pub time: Option<String>,

    /// Treat NEWGROUPS/NEWNEWS timestamps as UTC.
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub gmt: bool,

    /// Article selector for OVER/HDR/XHDR requests; XOVER accepts only a range or current article.
    #[arg(long)]
    pub selector: Option<String>,

    /// Tokio runtime worker threads. Use 1 for the current-thread runtime.
    #[arg(long, default_value_t = 1)]
    pub threads: usize,

    /// Per-connection read buffer size.
    #[arg(long, default_value_t = CLIENT_READER_CAPACITY)]
    pub read_buffer_bytes: usize,
    /// Maximum response frame size accepted by load mode.
    #[arg(long, default_value_t = DEFAULT_MAX_LOAD_RESPONSE_BYTES)]
    pub max_response_bytes: usize,

    /// Maximum in-flight requests allowed on the connection.
    #[arg(long, default_value_t = 64)]
    pub pipeline_depth: usize,

    /// Comma-separated target ports. When set, clients rotate across these ports on the connect host.
    #[arg(long, value_delimiter = ',')]
    pub ports: Vec<u16>,

    /// Tab-separated segment file. Lines are SIZE<TAB>MSGID; SIZE is the input-declared segment size, not complete NNTP wire-frame bytes.
    #[arg(long)]
    pub segments: Option<PathBuf>,

    /// Total ARTICLE/BODY commands to complete. Use 0 to disable this limit.
    #[arg(long, default_value_t = 0)]
    pub requests: u64,

    /// Received response bytes to complete. Use 0 to disable this limit.
    #[arg(long, default_value_t = 0)]
    pub transfer_bytes: u64,

    /// Seconds to run. Use 0 to disable this limit.
    #[arg(long, default_value_t = 0)]
    pub duration_secs: u64,
    /// Maximum time allowed to establish a connection and read its greeting.
    #[arg(long, default_value_t = 30)]
    pub setup_timeout_secs: u64,

    /// Maximum time allowed for each response while draining in-flight work.
    #[arg(long, default_value_t = 5)]
    pub drain_timeout_secs: u64,

    /// Target request arrival rate for an offered-load latency experiment.
    #[arg(long)]
    pub offered_rate: Option<f64>,

    /// Maximum latency represented by the bounded histogram.
    #[arg(long, default_value_t = DEFAULT_LATENCY_RANGE_MS)]
    pub latency_range_ms: u64,

    /// Histogram precision in microseconds.
    #[arg(long, default_value_t = DEFAULT_LATENCY_PRECISION_US)]
    pub latency_precision_us: u64,

    /// Concurrent TCP connections for load mode.
    #[arg(long, default_value_t = 1)]
    pub connections: usize,

    /// Offset used when this process owns a shard of the total client set.
    #[arg(long, default_value_t = 0)]
    pub client_offset: usize,

    /// Total clients across all cooperating client processes. Use 0 to mean --connections.
    #[arg(long, default_value_t = 0)]
    pub total_clients: usize,

    /// Command mix generated by each connection in load mode.
    #[arg(long, value_enum, default_value_t = ClientCommandMix::Alternate)]
    pub command_mix: ClientCommandMix,

    /// First numeric article id used in generated Message-IDs.
    #[arg(long, default_value_t = 1)]
    pub start_id: u64,
    /// Synthetic workload identity policy used when no segment file is supplied.
    #[arg(long, value_enum, default_value_t = LoadWorkloadPolicy::Disjoint)]
    pub workload_policy: LoadWorkloadPolicy,

    /// Response identity verification policy for load mode.
    #[arg(long, value_enum, default_value_t = LoadVerificationPolicy::None)]
    pub verification_policy: LoadVerificationPolicy,

    /// Print final machine-readable CSV: requests,bytes,elapsed_s,cpu_s,rss_kib.
    #[arg(long, default_value_t = false)]
    pub csv: bool,
    /// Print the complete load result and configuration as a JSON manifest.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Print benchmark statistics at this interval. Use 0 to disable periodic output.
    #[arg(long, default_value_t = 1)]
    pub stats_interval_secs: u64,

    /// Set TCP_NODELAY on client sockets.
    #[arg(long, default_value_t = true)]
    pub nodelay: bool,

    /// Socket receive buffer size in bytes. Use 0 to leave the OS default.
    #[arg(long, default_value_t = DEFAULT_SOCKET_BUFFER)]
    pub socket_recv_buffer: usize,

    /// Socket send buffer size in bytes. Use 0 to leave the OS default.
    #[arg(long, default_value_t = DEFAULT_SOCKET_BUFFER)]
    pub socket_send_buffer: usize,

    /// Connect using pure-Rust TLS (rustls + ring).
    #[arg(long, default_value_t = false)]
    pub tls: bool,

    /// Skip TLS certificate and hostname verification (for self-signed test servers).
    #[arg(long, default_value_t = false)]
    pub tls_insecure: bool,

    /// PEM CA certificate bundle path for verifying the server certificate.
    #[arg(long)]
    pub tls_ca: Option<PathBuf>,

    /// Override the TLS server name (SNI and certificate verification name).
    #[arg(long)]
    pub tls_server_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FetchRequestKind {
    Article,
    Body,
    Head,
    Stat,
    ListActive,
    ListActiveTimes,
    ListNewsgroups,
    ListOverviewFmt,
    ListHeaders,
    ListDistribPats,
    Group,
    Listgroup,
    Last,
    Next,
    Newgroups,
    Newnews,
    Post,
    Ihave,
    Check,
    Takethis,
    AuthinfoUser,
    AuthinfoPass,
    Starttls,
    Over,
    Xover,
    Hdr,
    Xhdr,
    List,
    Help,
    Capabilities,
    Date,
    ModeReader,
    ModeStream,
    Quit,
}

#[derive(Debug)]
struct SegmentSet {
    ids: Box<[MessageId<'static>]>,
    /// Declared input segment size, not complete NNTP wire-frame bytes.
    declared_sizes: Box<[u64]>,
}

impl SegmentSet {
    #[must_use]
    fn declared_size(&self, index: usize) -> u64 {
        self.declared_sizes[index]
    }
    #[must_use]
    fn total_declared_size(&self) -> u64 {
        (0..self.ids.len()).fold(0, |total, index| {
            total.saturating_add(self.declared_size(index))
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
pub async fn run_fetch(args: FetchArgs) -> io::Result<()> {
    validate_fetch_args(&args).map_err(map_client_error)?;
    if args.session.is_some() {
        let response = scripted_session_response(&args)
            .await
            .map_err(map_client_error)?;
        return io::stdout().write_all(&response);
    }
    if args.request.is_some() {
        let response = fetch_response(&args).await.map_err(map_client_error)?;
        io::stdout().write_all(response.as_bytes())
    } else {
        run_load(args).await
    }
}

pub async fn fetch_response(args: &FetchArgs) -> Result<OwnedResponse, ClientError> {
    let prepared = prepare_fetch(args)?;
    let connection = connect_fetch_client(args).await?;
    match prepared {
        PreparedFetch::Post(article) => {
            connection
                .post_article(ArticleTransfer::from_owned(article))
                .await
        }
        PreparedFetch::Ihave {
            message_id,
            article,
        } => {
            connection
                .ihave_article(message_id, ArticleTransfer::from_owned(article))
                .await
        }
        PreparedFetch::TakeThis {
            message_id,
            article,
        } => {
            connection
                .takethis(message_id, ArticleTransfer::from_owned(article))
                .await
        }
        PreparedFetch::Request(request) => connection.execute(request).await,
    }
}

enum PreparedFetch {
    Request(Request<'static>),
    Post(Vec<u8>),
    Ihave {
        message_id: MessageId<'static>,
        article: Vec<u8>,
    },
    TakeThis {
        message_id: MessageId<'static>,
        article: Vec<u8>,
    },
}

fn prepare_fetch(args: &FetchArgs) -> Result<PreparedFetch, ClientError> {
    validate_fetch_args(args)?;
    let article = article_bytes_from_args(args)?;
    match (args.request, article) {
        (Some(FetchRequestKind::Post), Some(article)) => Ok(PreparedFetch::Post(article)),
        (Some(FetchRequestKind::Ihave), Some(article)) => {
            let message_id = args
                .message_id
                .as_deref()
                .ok_or(ClientError::MissingMessageId)?;
            Ok(PreparedFetch::Ihave {
                message_id: MessageId::from_str_or_wrap(message_id)
                    .map_err(|_| ClientError::InvalidMessageId)?,
                article,
            })
        }
        (Some(FetchRequestKind::Takethis), Some(article)) => {
            let message_id = args
                .message_id
                .as_deref()
                .ok_or(ClientError::MissingMessageId)?;
            Ok(PreparedFetch::TakeThis {
                message_id: MessageId::from_str_or_wrap(message_id)
                    .map_err(|_| ClientError::InvalidMessageId)?,
                article,
            })
        }
        (Some(FetchRequestKind::Takethis), None) => Err(ClientError::MissingArticleBody),
        _ => Ok(PreparedFetch::Request(fetch_request(args)?)),
    }
}

async fn connect_fetch_client(args: &FetchArgs) -> Result<ClientConnection, ClientError> {
    let options = ClientOptions {
        read_buffer_bytes: args.read_buffer_bytes.max(terminator::TERMINATOR_TAIL_SIZE),
        nodelay: args.nodelay,
        socket_recv_buffer: args.socket_recv_buffer,
        socket_send_buffer: args.socket_send_buffer,
        pipeline_depth: args.pipeline_depth.clamp(1, 4096),
        ..ClientOptions::default()
    };
    if let Some(tls) = tls::build_client_tls_config(
        args.connect,
        args.tls,
        args.tls_insecure,
        args.tls_ca.as_deref(),
        args.tls_server_name.as_deref(),
    )? {
        ClientConnection::connect_tls_with_options(args.connect, options, tls).await
    } else {
        ClientConnection::connect_with_options(args.connect, options).await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
pub async fn run_load(args: FetchArgs) -> io::Result<()> {
    let config = LoadConfig::from_args(args)?;
    let start_cpu_ticks = process_cpu_ticks();
    let started = Instant::now();
    let stats = Arc::new(Stats::new());
    let stop = Arc::new(AtomicBool::new(false));

    if !config.csv && !config.json {
        eprintln!(
            "nntpbench client connecting to {} requests={:?} transfer_bytes={} duration_secs={} connections={} total_clients={} client_offset={} pipeline_depth={} command_mix={:?} workload_policy={:?} verification_policy={:?} segments={} declared_segment_bytes={} offered_rate={:?} latency_range_ms={} latency_precision_us={} max_response_bytes={}",
            config.connect,
            config.requests,
            config.transfer_bytes,
            config.duration.as_secs(),
            config.connections,
            config.total_clients,
            config.client_offset,
            config.pipeline_depth,
            config.command_mix,
            config.workload_policy,
            config.verification_policy,
            config
                .segments
                .as_ref()
                .map_or(0, |segments| segments.ids.len()),
            config
                .segments
                .as_ref()
                .map_or(0, |segments| segments.total_declared_size()),
            config.offered_rate,
            config.latency_range.as_millis(),
            config.latency_precision.as_micros(),
            config.max_response_bytes,
        );
    }

    if config.stats_interval != Duration::ZERO {
        tokio::spawn(report_stats(stats.clone(), config.stats_interval));
    }

    tokio::spawn({
        let stop = stop.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::Release);
            }
        }
    });

    if config.duration != Duration::ZERO {
        tokio::spawn({
            let stop = stop.clone();
            let duration = config.duration;
            async move {
                time::sleep(duration).await;
                stop.store(true, Ordering::Release);
            }
        });
    }

    let mut sessions = JoinSet::new();
    let mut lifecycle = LoadSessionOutcome::default();
    for connection_index in 0..config.connections {
        let global_index = config.client_offset + connection_index;
        let requests = requests_for_connection(config.requests, config.total_clients, global_index);
        let session = LoadSession::new(&config, global_index, config.start_id, requests);
        let stats = stats.clone();
        let stop = stop.clone();
        sessions.spawn(async move { session.run(stats, stop).await });
    }

    while let Some(result) = sessions.join_next().await {
        match result {
            Ok(Ok(outcome)) => lifecycle.merge(outcome),
            Ok(Err(err)) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                stop.store(true, Ordering::Release);
                sessions.abort_all();
                return Err(err);
            }
            Err(err) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                stop.store(true, Ordering::Release);
                sessions.abort_all();
                return Err(io::Error::other(err));
            }
        }
    }

    if config.csv {
        let snapshot = stats.snapshot();
        println!(
            "{},{},{:.9},{:.9},{}",
            snapshot.commands,
            snapshot.bytes_sent,
            started.elapsed().as_secs_f64(),
            cpu_seconds_since(start_cpu_ticks),
            process_rss_kib()
        );
    } else if config.json {
        println!(
            "{}",
            render_load_manifest(
                &config,
                stats.snapshot(),
                &lifecycle,
                started.elapsed(),
                cpu_seconds_since(start_cpu_ticks),
                process_rss_kib(),
            )
        );
    } else {
        stats.print_snapshot("final");
    }

    eprintln!(
        "load phases setup_secs={:.3} measurement_secs={:.3} drain_secs={:.3} target_bytes={} measured_bytes={} drained_requests={} incomplete_requests={} timed_out_connections={} offered_scheduled={} offered_issued={} offered_completed={} missed_issue_deadlines={} peak_backlog={} schedule_p50_us={} schedule_p95_us={} response_p50_us={} response_p95_us={}",
        lifecycle.setup_elapsed.as_secs_f64(),
        lifecycle.measurement_elapsed.as_secs_f64(),
        lifecycle.drain_elapsed.as_secs_f64(),
        config.transfer_bytes,
        stats.snapshot().bytes_sent,
        lifecycle.drained_requests,
        lifecycle.incomplete_requests,
        lifecycle.timed_out_connections,
        lifecycle.scheduled_requests,
        lifecycle.issued_requests,
        lifecycle.completed_requests,
        lifecycle.missed_issue_deadlines,
        lifecycle.peak_backlog,
        histogram_percentile_us(lifecycle.schedule_delay_histogram.as_ref(), 0.50),
        histogram_percentile_us(lifecycle.schedule_delay_histogram.as_ref(), 0.95),
        histogram_percentile_us(lifecycle.latency_histogram.as_ref(), 0.50),
        histogram_percentile_us(lifecycle.latency_histogram.as_ref(), 0.95),
    );

    Ok(())
}

fn json_string(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(result, "\\u{:04x}", character as u32);
            }
            character => result.push(character),
        }
    }
    result.push('"');
    result
}

fn json_debug<T: std::fmt::Debug>(value: &T) -> String {
    json_string(&format!("{value:?}"))
}

fn json_option_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |value| value.to_string())
}

fn json_option_f64(value: Option<f64>) -> String {
    value
        .filter(|value| value.is_finite())
        .map_or_else(|| "null".to_string(), |value| format!("{value:.9}"))
}

fn json_u16_array(values: &[u16]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index != 0 {
            result.push(',');
        }
        result.push_str(&value.to_string());
    }
    result.push(']');
    result
}

fn cpu_model() -> Option<String> {
    fs::read_to_string("/proc/cpuinfo")
        .ok()?
        .lines()
        .find_map(|line| {
            let (_, value) = line.split_once(':')?;
            line.starts_with("model name")
                .then(|| value.trim().to_owned())
        })
}

fn update_workload_identity(hasher: &mut Md5, tag: u8, value: &[u8]) {
    hasher.update([tag]);
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn workload_identity(config: &LoadConfig) -> String {
    let mut hasher = Md5::new();
    hasher.update(b"nntpbench-workload-v1");
    update_workload_identity(
        &mut hasher,
        0,
        &config.requests.unwrap_or_default().to_le_bytes(),
    );
    update_workload_identity(&mut hasher, 1, &config.transfer_bytes.to_le_bytes());
    update_workload_identity(&mut hasher, 2, &config.duration.as_nanos().to_le_bytes());
    match config.offered_rate {
        Some(rate) => {
            update_workload_identity(&mut hasher, 3, &[1]);
            update_workload_identity(&mut hasher, 4, &rate.to_bits().to_le_bytes());
        }
        None => update_workload_identity(&mut hasher, 3, &[0]),
    }
    update_workload_identity(&mut hasher, 5, &(config.connections as u64).to_le_bytes());
    update_workload_identity(&mut hasher, 6, &(config.client_offset as u64).to_le_bytes());
    update_workload_identity(&mut hasher, 7, &(config.total_clients as u64).to_le_bytes());
    update_workload_identity(
        &mut hasher,
        8,
        &(config.pipeline_depth as u64).to_le_bytes(),
    );
    update_workload_identity(
        &mut hasher,
        9,
        &[match config.command_mix {
            ClientCommandMix::Article => 0,
            ClientCommandMix::Body => 1,
            ClientCommandMix::Alternate => 2,
            ClientCommandMix::Stat => 3,
            ClientCommandMix::Mixed => 4,
        }],
    );
    update_workload_identity(&mut hasher, 10, &config.start_id.to_le_bytes());
    update_workload_identity(
        &mut hasher,
        11,
        &[match config.workload_policy {
            LoadWorkloadPolicy::Disjoint => 0,
            LoadWorkloadPolicy::Shared => 1,
            LoadWorkloadPolicy::Repeat => 2,
        }],
    );
    if let Some(segments) = &config.segments {
        for (index, message_id) in segments.ids.iter().enumerate() {
            update_workload_identity(
                &mut hasher,
                12,
                &segments.declared_size(index).to_le_bytes(),
            );
            update_workload_identity(&mut hasher, 13, message_id.as_str().as_bytes());
        }
    }
    let digest = hasher.finalize();
    let mut identity = String::with_capacity(36);
    identity.push_str("md5:");
    for byte in digest {
        write!(&mut identity, "{byte:02x}").expect("writing to a string cannot fail");
    }
    identity
}

fn render_load_manifest(
    config: &LoadConfig,
    snapshot: Snapshot,
    lifecycle: &LoadSessionOutcome,
    elapsed: Duration,
    cpu_seconds: f64,
    rss_kib: u64,
) -> String {
    let segments = config.segments.as_ref().map_or_else(
        || "null".to_string(),
        |segments| {
            format!(
                "{{\"count\":{},\"declared_bytes\":{}}}",
                segments.ids.len(),
                segments.total_declared_size()
            )
        },
    );
    let article_store = if config.segments.is_some() {
        "segment_file"
    } else {
        "synthetic"
    };

    format!(
        concat!(
            "{{\"schema_version\":1,\"tool\":\"nntpbench\",\"version\":{},\"mode\":\"load\",",
            "\"workload_identity\":{},",
            "\"host\":{{\"os\":{},\"arch\":{},\"cpu_model\":{},\"loopback\":{}}},",
            "\"byte_counter\":\"client response wire-frame bytes\",\"byte_counter_includes\":\"status line, headers, body, and terminator\",",
            "\"config\":{{",
            "\"connect\":{},\"runtime_threads\":{},\"ports\":{},\"requests\":{},\"transfer_bytes\":{},",
            "\"duration_secs\":{:.9},\"setup_timeout_secs\":{:.9},\"drain_timeout_secs\":{:.9},",
            "\"offered_rate\":{},\"latency_range_ms\":{},\"latency_precision_us\":{},",
            "\"connections\":{},\"client_offset\":{},\"total_clients\":{},\"pipeline_depth\":{},",
            "\"command_mix\":{},\"start_id\":{},\"workload_policy\":{},\"verification_policy\":{},",
            "\"segments\":{},\"read_buffer_bytes\":{},\"max_response_bytes\":{},",
            "\"nodelay\":{},\"socket_recv_buffer\":{},\"socket_send_buffer\":{},",
            "\"csv\":{},\"json\":{},\"stats_interval_secs\":{}",
            "}},",
            "\"workload\":{{\"article_store\":{},\"article_size_bytes\":null,",
            "\"body_size_bytes\":null,\"tls\":{},\"auth\":false}},",
            "\"phases\":{{\"setup_secs\":{:.9},\"measurement_secs\":{:.9},",
            "\"drain_secs\":{:.9},\"total_elapsed_secs\":{:.9}}},",
            "\"results\":{{\"commands\":{},\"article_responses\":{},\"body_responses\":{},",
            "\"stat_responses\":{},\"response_wire_bytes\":{},\"errors\":{},\"accepted_connections\":{},",
            "\"outcomes\":{{\"scheduled\":{},\"issued\":{},\"completed\":{},",
            "\"drained\":{},\"incomplete\":{},\"timed_out_connections\":{},",
            "\"missed_issue_deadlines\":{},\"peak_backlog\":{}}},",
            "\"latency_us\":{{\"p50\":{},\"p95\":{}}},",
            "\"schedule_delay_us\":{{\"p50\":{},\"p95\":{}}}}},",
            "\"process\":{{\"role\":\"client\",\"cpu_seconds\":{:.9},\"rss_kib\":{}}}}}"
        ),
        json_string(env!("CARGO_PKG_VERSION")),
        json_string(&workload_identity(config)),
        json_string(std::env::consts::OS),
        json_string(std::env::consts::ARCH),
        json_option_string(cpu_model()),
        config.connect.ip().is_loopback(),
        json_string(&config.connect.to_string()),
        config.runtime_threads,
        json_u16_array(&config.ports),
        json_option_u64(config.requests),
        config.transfer_bytes,
        config.duration.as_secs_f64(),
        config.setup_timeout.as_secs_f64(),
        config.drain_timeout.as_secs_f64(),
        json_option_f64(config.offered_rate),
        config.latency_range.as_millis(),
        config.latency_precision.as_micros(),
        config.connections,
        config.client_offset,
        config.total_clients,
        config.pipeline_depth,
        json_debug(&config.command_mix),
        config.start_id,
        json_debug(&config.workload_policy),
        json_debug(&config.verification_policy),
        segments,
        config.read_buffer_bytes,
        config.max_response_bytes,
        config.nodelay,
        config.socket_recv_buffer,
        config.socket_send_buffer,
        config.csv,
        config.json,
        config.stats_interval.as_secs(),
        json_string(article_store),
        config.tls.is_some(),
        lifecycle.setup_elapsed.as_secs_f64(),
        lifecycle.measurement_elapsed.as_secs_f64(),
        lifecycle.drain_elapsed.as_secs_f64(),
        elapsed.as_secs_f64(),
        snapshot.commands,
        snapshot.article_requests,
        snapshot.body_requests,
        snapshot.commands - snapshot.article_requests - snapshot.body_requests,
        snapshot.bytes_sent,
        snapshot.errors,
        snapshot.accepted_connections,
        lifecycle.scheduled_requests,
        lifecycle.issued_requests,
        lifecycle.completed_requests,
        lifecycle.drained_requests,
        lifecycle.incomplete_requests,
        lifecycle.timed_out_connections,
        lifecycle.missed_issue_deadlines,
        lifecycle.peak_backlog,
        histogram_percentile_us(lifecycle.latency_histogram.as_ref(), 0.50),
        histogram_percentile_us(lifecycle.latency_histogram.as_ref(), 0.95),
        histogram_percentile_us(lifecycle.schedule_delay_histogram.as_ref(), 0.50),
        histogram_percentile_us(lifecycle.schedule_delay_histogram.as_ref(), 0.95),
        cpu_seconds,
        rss_kib,
    )
}

fn render_server_manifest(
    config: &ServerConfig,
    snapshot: Snapshot,
    elapsed: Duration,
    cpu_seconds: f64,
    rss_kib: u64,
) -> String {
    format!(
        concat!(
            "{{\"schema_version\":1,\"tool\":\"nntpbench\",\"version\":{},\"mode\":\"server\",",
            "\"host\":{{\"os\":{},\"arch\":{},\"cpu_model\":{},\"loopback\":{}}},",
            "\"config\":{{\"listen\":{},\"body_bytes\":{},\"article_bytes\":{},",
            "\"payload_mode\":{},\"article_dir\":{},\"max_connections\":{},\"max_pipeline_depth\":{},",
            "\"stats_interval_secs\":{},\"flush\":{},\"pending_write_bytes\":{},",
            "\"nodelay\":{},\"socket_recv_buffer\":{},\"socket_send_buffer\":{},",
            "\"tls\":{},\"latency_ms\":{},\"latency_jitter_ms\":{},",
            "\"max_mbps\":{},\"per_conn_mbps\":{},\"miss_rate\":{:.9}}},",
            "\"results\":{{\"accepted_connections\":{},\"refused_connections\":{},",
            "\"active_connections\":{},\"commands\":{},\"pipeline_batches\":{},",
            "\"article_responses\":{},\"body_responses\":{},",
            "\"wire_bytes_sent\":{},",
            "\"wire_bytes_includes\":\"greeting, status line, headers, body, and terminator\",",
            "\"errors\":{}}},",
            "\"process\":{{\"role\":\"server\",\"elapsed_seconds\":{:.9},",
            "\"cpu_seconds\":{:.9},\"rss_kib\":{}}}}}"
        ),
        json_string(env!("CARGO_PKG_VERSION")),
        json_string(std::env::consts::OS),
        json_string(std::env::consts::ARCH),
        json_option_string(cpu_model()),
        config.listen.ip().is_loopback(),
        json_string(&config.listen.to_string()),
        config.body_bytes,
        config.article_bytes,
        json_debug(&config.payload_mode),
        json_option_string(
            config
                .article_dir
                .as_deref()
                .map(|path| path.display().to_string())
        ),
        config.max_connections,
        config.max_pipeline_depth,
        config.stats_interval.as_secs(),
        config.flush,
        config.pending_write_bytes,
        config.nodelay,
        config.socket_recv_buffer,
        config.socket_send_buffer,
        config.tls_enabled,
        config.latency_ms,
        config.latency_jitter_ms,
        json_option_f64(config.max_mbps),
        json_option_f64(config.per_conn_mbps),
        config.miss_rate,
        snapshot.accepted_connections,
        snapshot.refused_connections,
        snapshot.active_connections,
        snapshot.commands,
        snapshot.pipeline_batches,
        snapshot.article_requests,
        snapshot.body_requests,
        snapshot.bytes_sent,
        snapshot.errors,
        elapsed.as_secs_f64(),
        cpu_seconds,
        rss_kib,
    )
}

fn json_option_string(value: Option<String>) -> String {
    value.map_or_else(|| "null".to_string(), |value| json_string(&value))
}

fn histogram_percentile_us(histogram: Option<&LatencyHistogram>, quantile: f64) -> u64 {
    histogram
        .and_then(|histogram| histogram.percentile(quantile))
        .map_or(0, |duration| {
            duration.as_micros().try_into().unwrap_or(u64::MAX)
        })
}

#[derive(Debug, Clone)]
struct LoadConfig {
    connect: SocketAddr,
    runtime_threads: usize,
    ports: Box<[u16]>,
    segments: Option<Arc<SegmentSet>>,
    requests: Option<u64>,
    transfer_bytes: u64,
    duration: Duration,
    setup_timeout: Duration,
    drain_timeout: Duration,
    offered_rate: Option<f64>,
    latency_range: Duration,
    latency_precision: Duration,
    connections: usize,
    client_offset: usize,
    total_clients: usize,
    pipeline_depth: usize,
    command_mix: ClientCommandMix,
    start_id: u64,
    workload_policy: LoadWorkloadPolicy,
    verification_policy: LoadVerificationPolicy,
    read_buffer_bytes: usize,
    max_response_bytes: usize,
    nodelay: bool,
    socket_recv_buffer: usize,
    socket_send_buffer: usize,
    csv: bool,
    json: bool,
    stats_interval: Duration,
    tls: Option<ClientTlsConfig>,
}

impl LoadConfig {
    fn from_args(args: FetchArgs) -> io::Result<Self> {
        let connections = args.connections.max(1);
        if args.csv && args.json {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "csv and json output are mutually exclusive",
            ));
        }
        if args.max_response_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max response bytes must be positive",
            ));
        }
        let total_clients = if args.total_clients == 0 {
            connections
        } else {
            args.total_clients
        };
        if matches!(args.workload_policy, LoadWorkloadPolicy::Disjoint)
            && args
                .client_offset
                .checked_add(connections)
                .is_none_or(|end| end > total_clients)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disjoint workload clients exceed total_clients",
            ));
        }

        let latency_range = Duration::from_millis(args.latency_range_ms);
        let latency_precision = Duration::from_micros(args.latency_precision_us);
        LatencyHistogram::new(latency_range, latency_precision)?;

        let segments = args
            .segments
            .as_deref()
            .map(read_segments)
            .transpose()?
            .map(Arc::new);
        let tls = tls::build_client_tls_config(
            args.connect,
            args.tls,
            args.tls_insecure,
            args.tls_ca.as_deref(),
            args.tls_server_name.as_deref(),
        )?;

        Ok(Self {
            connect: args.connect,
            runtime_threads: args.threads,
            ports: args.ports.into_boxed_slice(),
            segments,
            requests: (args.requests != 0).then_some(args.requests),
            transfer_bytes: args.transfer_bytes,
            duration: Duration::from_secs(args.duration_secs),
            setup_timeout: Duration::from_secs(args.setup_timeout_secs.max(1)),
            drain_timeout: Duration::from_secs(args.drain_timeout_secs.max(1)),
            offered_rate: args.offered_rate,
            latency_range,
            latency_precision,
            connections,
            client_offset: args.client_offset,
            total_clients,
            pipeline_depth: args.pipeline_depth.clamp(1, 4096),
            command_mix: args.command_mix,
            start_id: args.start_id,
            workload_policy: args.workload_policy,
            verification_policy: args.verification_policy,
            read_buffer_bytes: args.read_buffer_bytes.max(terminator::TERMINATOR_TAIL_SIZE),
            max_response_bytes: args.max_response_bytes,
            nodelay: args.nodelay,
            socket_recv_buffer: args.socket_recv_buffer,
            socket_send_buffer: args.socket_send_buffer,
            csv: args.csv,
            json: args.json,
            stats_interval: Duration::from_secs(args.stats_interval_secs),
            tls,
        })
    }

    fn endpoint_for(&self, global_index: usize) -> SocketAddr {
        let mut connect = self.connect;
        if !self.ports.is_empty() {
            connect.set_port(self.ports[global_index % self.ports.len()]);
        }
        connect
    }
}

#[derive(Debug)]
struct LoadSession {
    connect: SocketAddr,
    segments: Option<Arc<SegmentSet>>,
    client_index: usize,
    total_clients: usize,
    requests: Option<u64>,
    transfer_bytes: u64,
    next_id: u64,
    workload_policy: LoadWorkloadPolicy,
    verification_policy: LoadVerificationPolicy,
    setup_timeout: Duration,
    drain_timeout: Duration,
    offered_rate: Option<f64>,
    latency_range: Duration,
    latency_precision: Duration,
    pipeline_depth: usize,
    command_mix: ClientCommandMix,
    read_buffer_bytes: usize,
    max_response_bytes: usize,
    nodelay: bool,
    socket_recv_buffer: usize,
    socket_send_buffer: usize,
    tls: Option<ClientTlsConfig>,
}

#[derive(Debug, Default)]
struct LoadSessionOutcome {
    setup_elapsed: Duration,
    measurement_elapsed: Duration,
    drain_elapsed: Duration,
    timed_out_connections: u64,
    drained_requests: u64,
    incomplete_requests: u64,
    scheduled_requests: u64,
    issued_requests: u64,
    completed_requests: u64,
    missed_issue_deadlines: u64,
    peak_backlog: u64,
    latency_histogram: Option<LatencyHistogram>,
    schedule_delay_histogram: Option<LatencyHistogram>,
}

impl LoadSessionOutcome {
    fn merge(&mut self, other: Self) {
        self.setup_elapsed = self.setup_elapsed.max(other.setup_elapsed);
        self.measurement_elapsed = self.measurement_elapsed.max(other.measurement_elapsed);
        self.drain_elapsed = self.drain_elapsed.max(other.drain_elapsed);
        self.timed_out_connections += other.timed_out_connections;
        self.drained_requests += other.drained_requests;
        self.incomplete_requests += other.incomplete_requests;
        self.scheduled_requests += other.scheduled_requests;
        self.issued_requests += other.issued_requests;
        self.completed_requests += other.completed_requests;
        self.missed_issue_deadlines += other.missed_issue_deadlines;
        self.peak_backlog = self.peak_backlog.max(other.peak_backlog);
        match (&mut self.latency_histogram, other.latency_histogram) {
            (Some(histogram), Some(other)) => histogram.merge(other),
            (None, Some(other)) => self.latency_histogram = Some(other),
            _ => {}
        }
        match (
            &mut self.schedule_delay_histogram,
            other.schedule_delay_histogram,
        ) {
            (Some(histogram), Some(other)) => histogram.merge(other),
            (None, Some(other)) => self.schedule_delay_histogram = Some(other),
            _ => {}
        }
    }
}

/// Poll `future` once immediately before arming a reusable pinned `Sleep` timer
/// so operations satisfied by already-buffered bytes or non-blocking socket I/O
/// avoid timer-wheel churn while keeping a single timer resource per connection.
async fn await_with_reusable_timeout<F: Future>(
    sleep: &mut Pin<&mut time::Sleep>,
    duration: Duration,
    future: F,
) -> Result<F::Output, ()> {
    let mut future = std::pin::pin!(future);
    if let std::task::Poll::Ready(output) =
        poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await
    {
        return Ok(output);
    }
    sleep.as_mut().reset(time::Instant::now() + duration);
    poll_fn(|cx| {
        if let std::task::Poll::Ready(output) = future.as_mut().poll(cx) {
            return std::task::Poll::Ready(Ok(output));
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(()));
        }
        std::task::Poll::Pending
    })
    .await
}

impl LoadSession {
    fn new(config: &LoadConfig, global_index: usize, start_id: u64, requests: Option<u64>) -> Self {
        Self {
            connect: config.endpoint_for(global_index),
            segments: config.segments.clone(),
            client_index: global_index,
            total_clients: config.total_clients,
            requests,
            transfer_bytes: config.transfer_bytes,
            next_id: start_id,
            workload_policy: config.workload_policy,
            verification_policy: config.verification_policy,
            setup_timeout: config.setup_timeout,
            drain_timeout: config.drain_timeout,
            offered_rate: config.offered_rate,
            latency_range: config.latency_range,
            latency_precision: config.latency_precision,
            pipeline_depth: config.pipeline_depth,
            command_mix: config.command_mix,
            read_buffer_bytes: config.read_buffer_bytes,
            max_response_bytes: config.max_response_bytes,
            nodelay: config.nodelay,
            socket_recv_buffer: config.socket_recv_buffer,
            socket_send_buffer: config.socket_send_buffer,
            tls: config.tls.clone(),
        }
    }
    fn expected_message_id(
        &self,
        command_id: u64,
        request_index: u64,
    ) -> io::Result<Option<MessageId<'static>>> {
        if !self.verification_policy.verifies(request_index) {
            return Ok(None);
        }
        let synthetic_id = synthetic_request_id(
            self.next_id,
            self.client_index,
            request_index,
            self.total_clients,
            self.workload_policy,
        );
        request_message_id_for_command(
            client_command_kind(command_id, self.command_mix),
            synthetic_id,
            request_index,
            self.segments.as_deref(),
            self.client_index,
            self.total_clients,
        )
        .map(Some)
    }

    async fn run(self, stats: Arc<Stats>, stop: Arc<AtomicBool>) -> io::Result<LoadSessionOutcome> {
        stats.accepted_connections.fetch_add(1, Ordering::Relaxed);
        stats.active_connections.fetch_add(1, Ordering::Relaxed);

        let result = self.run_inner(&stats, &stop).await;
        stats.active_connections.fetch_sub(1, Ordering::Relaxed);
        result
    }

    fn timeout_outcome(
        &self,
        mut outcome: LoadSessionOutcome,
        measurement_started: Instant,
        in_flight: usize,
    ) -> LoadSessionOutcome {
        outcome.measurement_elapsed = measurement_started.elapsed();
        outcome.drain_elapsed = self.drain_timeout;
        outcome.timed_out_connections = 1;
        outcome.incomplete_requests = in_flight as u64;
        outcome
    }

    async fn run_inner(self, stats: &Stats, stop: &AtomicBool) -> io::Result<LoadSessionOutcome> {
        if let Some(tls) = self.tls.clone() {
            let setup_started = Instant::now();
            let setup = time::timeout(self.setup_timeout, async {
                let socket = connect_client_socket(
                    self.connect,
                    self.nodelay,
                    self.socket_recv_buffer,
                    self.socket_send_buffer,
                )
                .await?;
                let mut stream = connect_client_tls(socket, &tls).await?;
                read_greeting(&mut stream).await?;
                Ok::<_, io::Error>(stream)
            })
            .await;
            let setup_elapsed = setup_started.elapsed();
            let mut stream = match setup {
                Ok(stream) => stream?,
                Err(_) => {
                    return Ok(LoadSessionOutcome {
                        setup_elapsed,
                        timed_out_connections: 1,
                        ..LoadSessionOutcome::default()
                    });
                }
            };
            let outcome = self
                .run_load_loop(&mut stream, stats, stop, setup_elapsed)
                .await?;
            let _ = time::timeout(self.drain_timeout, stream.shutdown()).await;
            return Ok(outcome);
        }

        let setup_started = Instant::now();
        let setup = time::timeout(self.setup_timeout, async {
            let mut stream = connect_client_socket(
                self.connect,
                self.nodelay,
                self.socket_recv_buffer,
                self.socket_send_buffer,
            )
            .await?;
            read_greeting(&mut stream).await?;
            Ok::<_, io::Error>(stream)
        })
        .await;
        let setup_elapsed = setup_started.elapsed();
        let mut stream = match setup {
            Ok(stream) => stream?,
            Err(_) => {
                return Ok(LoadSessionOutcome {
                    setup_elapsed,
                    timed_out_connections: 1,
                    ..LoadSessionOutcome::default()
                });
            }
        };
        self.run_load_loop(&mut stream, stats, stop, setup_elapsed)
            .await
    }

    fn can_issue_more(&self, issued: u64, stats: &Stats, stop: &AtomicBool) -> bool {
        !stop.load(Ordering::Acquire)
            && self.requests.is_none_or(|requests| issued < requests)
            && !transfer_limit_reached(stats, self.transfer_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_completed_response(
        &self,
        command_id: u64,
        response_len: usize,
        was_draining: bool,
        stats: &Stats,
        stop: &AtomicBool,
        session_stats: &mut SessionStats,
        outcome: &mut LoadSessionOutcome,
        issued_times: &mut VecDeque<Instant>,
        record_schedule_latency: bool,
    ) {
        if record_schedule_latency {
            outcome.completed_requests += 1;
            if let Some(issued_at) = issued_times.pop_front()
                && let Some(histogram) = outcome.latency_histogram.as_mut()
            {
                histogram.record(Instant::now().saturating_duration_since(issued_at));
            }
        }

        stats
            .bytes_sent
            .fetch_add(response_len as u64, Ordering::Relaxed);
        session_stats.commands = session_stats.commands.wrapping_add(1);
        if was_draining {
            outcome.drained_requests += 1;
        }
        #[cfg(all(feature = "coz", target_os = "linux"))]
        coz::progress!("client.response");
        match client_command_kind(command_id, self.command_mix) {
            ClientCommandMix::Article => {
                session_stats.article_requests = session_stats.article_requests.wrapping_add(1);
            }
            ClientCommandMix::Body => {
                session_stats.body_requests = session_stats.body_requests.wrapping_add(1);
            }
            ClientCommandMix::Stat => {}
            ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
                unreachable!("client_command_kind should normalize command mixes")
            }
        }
        if session_stats.commands >= LOAD_STATS_FLUSH_COMMANDS {
            flush_load_session_stats(stats, session_stats);
        }

        if self.transfer_bytes != 0
            && stats.bytes_sent.load(Ordering::Relaxed) >= self.transfer_bytes
        {
            stop.store(true, Ordering::Release);
        }
    }

    async fn run_load_loop<S>(
        &self,
        stream: &mut S,
        stats: &Stats,
        stop: &AtomicBool,
        setup_elapsed: Duration,
    ) -> io::Result<LoadSessionOutcome>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let measurement_started = Instant::now();
        let schedule = self
            .offered_rate
            .map(|rate| OfferedLoadSchedule::new(rate, measurement_started))
            .transpose()?;
        let mut outcome = LoadSessionOutcome {
            setup_elapsed,
            ..LoadSessionOutcome::default()
        };
        let mut response_reader =
            LoadResponseReader::new(self.read_buffer_bytes, self.max_response_bytes);
        let mut request_buffer = Vec::with_capacity(self.pipeline_depth.saturating_mul(64));
        let mut timeout_sleep = std::pin::pin!(time::sleep(self.drain_timeout));

        if let Some(schedule) = schedule {
            outcome.latency_histogram = Some(LatencyHistogram::new(
                self.latency_range,
                self.latency_precision,
            )?);
            outcome.schedule_delay_histogram = Some(LatencyHistogram::new(
                self.latency_range,
                self.latency_precision,
            )?);
            return self
                .run_paced_load_loop(
                    stream,
                    stats,
                    stop,
                    measurement_started,
                    schedule,
                    &mut response_reader,
                    &mut request_buffer,
                    &mut timeout_sleep,
                    outcome,
                )
                .await;
        }

        let mut issued = 0_u64;
        let mut received = 0_u64;
        let mut in_flight = 0_usize;
        let mut issued_times = VecDeque::new();
        let mut session_stats = SessionStats::default();
        loop {
            if in_flight == 0 {
                let batch = self
                    .write_load_batch(
                        stream,
                        &mut request_buffer,
                        issued,
                        self.pipeline_depth,
                        stats,
                        stop,
                        &mut timeout_sleep,
                    )
                    .await;
                in_flight += match batch {
                    Ok(result) => result?,
                    Err(()) => {
                        return Ok(self.timeout_outcome(outcome, measurement_started, in_flight));
                    }
                };
                issued = issued.wrapping_add(in_flight as u64);
            }

            if in_flight == 0 {
                break;
            }

            let command_id = self.next_id.wrapping_add(received);
            let request_kind = request_kind_for_client_command(command_id, self.command_mix);
            let expected_message_id = self.expected_message_id(command_id, received)?;
            let mut active = ActiveLoadResponse::default();
            let response_len = if let Some(frame_len) = response_reader.advance_response(
                &mut active,
                request_kind,
                expected_message_id.as_ref().map(MessageId::as_str),
            )? {
                frame_len
            } else {
                match await_with_reusable_timeout(
                    &mut timeout_sleep,
                    self.drain_timeout,
                    response_reader.finish_response(
                        stream,
                        &mut active,
                        request_kind,
                        expected_message_id.as_ref().map(MessageId::as_str),
                    ),
                )
                .await
                {
                    Ok(result) => result?,
                    Err(()) => {
                        return Ok(self.timeout_outcome(outcome, measurement_started, in_flight));
                    }
                }
            };
            let was_draining = stop.load(Ordering::Acquire);
            received = received.wrapping_add(1);
            in_flight -= 1;
            self.record_completed_response(
                command_id,
                response_len,
                was_draining,
                stats,
                stop,
                &mut session_stats,
                &mut outcome,
                &mut issued_times,
                false,
            );

            if in_flight <= self.pipeline_depth / 2 {
                let batch = self
                    .write_load_batch(
                        stream,
                        &mut request_buffer,
                        issued,
                        self.pipeline_depth - in_flight,
                        stats,
                        stop,
                        &mut timeout_sleep,
                    )
                    .await;
                let filled = match batch {
                    Ok(result) => result?,
                    Err(()) => {
                        return Ok(self.timeout_outcome(outcome, measurement_started, in_flight));
                    }
                };
                issued = issued.wrapping_add(filled as u64);
                in_flight += filled;
            }
        }

        outcome.measurement_elapsed = measurement_started.elapsed();
        flush_load_session_stats(stats, &mut session_stats);

        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_paced_load_loop<S>(
        &self,
        stream: &mut S,
        stats: &Stats,
        stop: &AtomicBool,
        measurement_started: Instant,
        schedule: OfferedLoadSchedule,
        response_reader: &mut LoadResponseReader,
        request_buffer: &mut Vec<u8>,
        timeout_sleep: &mut Pin<&mut time::Sleep>,
        mut outcome: LoadSessionOutcome,
    ) -> io::Result<LoadSessionOutcome>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut pace_sleep = std::pin::pin!(time::sleep(Duration::ZERO));
        let mut active = ActiveLoadResponse::default();
        let mut issued = 0_u64;
        let mut received = 0_u64;
        let mut in_flight = 0_usize;
        let mut issued_times = VecDeque::with_capacity(self.pipeline_depth);
        let mut session_stats = SessionStats::default();
        let mut drain_armed = false;

        loop {
            if in_flight > 0 {
                let command_id = self.next_id.wrapping_add(received);
                let request_kind = request_kind_for_client_command(command_id, self.command_mix);
                let expected_message_id = self.expected_message_id(command_id, received)?;
                if let Some(response_len) = response_reader.advance_response(
                    &mut active,
                    request_kind,
                    expected_message_id.as_ref().map(MessageId::as_str),
                )? {
                    active = ActiveLoadResponse::default();
                    drain_armed = false;
                    let was_draining = stop.load(Ordering::Acquire);
                    received = received.wrapping_add(1);
                    in_flight -= 1;
                    self.record_completed_response(
                        command_id,
                        response_len,
                        was_draining,
                        stats,
                        stop,
                        &mut session_stats,
                        &mut outcome,
                        &mut issued_times,
                        true,
                    );
                    continue;
                }
            }

            let can_issue = self.can_issue_more(issued, stats, stop);
            if can_issue && in_flight < self.pipeline_depth {
                let issue_started = Instant::now();
                let due = schedule.due_count(issue_started).saturating_sub(issued);
                if due > 0 {
                    let capacity = usize::try_from(due)
                        .unwrap_or(usize::MAX)
                        .min(self.pipeline_depth - in_flight);
                    let batch = self
                        .write_load_batch(
                            stream,
                            request_buffer,
                            issued,
                            capacity,
                            stats,
                            stop,
                            timeout_sleep,
                        )
                        .await;
                    let filled = match batch {
                        Ok(result) => result?,
                        Err(()) => {
                            return Ok(self.timeout_outcome(
                                outcome,
                                measurement_started,
                                in_flight,
                            ));
                        }
                    };
                    if filled > 0 {
                        let actual_issue = Instant::now();
                        for index in 0..filled {
                            let request_index = issued.saturating_add(index as u64);
                            let deadline = schedule.deadline(request_index);
                            let delay = issue_started.saturating_duration_since(deadline);
                            outcome.scheduled_requests =
                                outcome.scheduled_requests.saturating_add(1);
                            outcome.issued_requests = outcome.issued_requests.saturating_add(1);
                            if delay >= schedule.interval {
                                outcome.missed_issue_deadlines =
                                    outcome.missed_issue_deadlines.saturating_add(1);
                            }
                            if let Some(histogram) = outcome.schedule_delay_histogram.as_mut() {
                                histogram.record(delay);
                            }
                            issued_times.push_back(actual_issue);
                        }
                        let backlog = schedule
                            .due_count(actual_issue)
                            .saturating_sub(issued.saturating_add(filled as u64));
                        outcome.peak_backlog = outcome.peak_backlog.max(backlog);
                        if in_flight == 0 {
                            drain_armed = false;
                        }
                        issued = issued.wrapping_add(filled as u64);
                        in_flight += filled;
                        continue;
                    }
                }
            }

            if in_flight == 0 {
                if !self.can_issue_more(issued, stats, stop) {
                    break;
                }
                let delay = schedule
                    .deadline(issued)
                    .saturating_duration_since(Instant::now());
                if !delay.is_zero() {
                    let wait = delay.min(Duration::from_millis(50));
                    pace_sleep.as_mut().reset(time::Instant::now() + wait);
                    pace_sleep.as_mut().await;
                }
                continue;
            }

            response_reader.compact_if_needed();
            if !drain_armed {
                timeout_sleep
                    .as_mut()
                    .reset(time::Instant::now() + self.drain_timeout);
                drain_armed = true;
            }

            let wait_for_pace = if can_issue && in_flight < self.pipeline_depth {
                let delay = schedule
                    .deadline(issued)
                    .saturating_duration_since(Instant::now());
                if delay.is_zero() {
                    continue;
                }
                pace_sleep.as_mut().reset(time::Instant::now() + delay);
                true
            } else {
                false
            };

            if wait_for_pace {
                tokio::select! {
                    biased;
                    read = read_into_load_buffer(
                        stream,
                        &mut response_reader.buffer,
                        response_reader.read_buffer_bytes,
                    ) => {
                        if read? == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "server closed before completing response",
                            ));
                        }
                        drain_armed = false;
                    }
                    () = pace_sleep.as_mut() => {}
                    () = timeout_sleep.as_mut() => {
                        return Ok(self.timeout_outcome(outcome, measurement_started, in_flight));
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    read = read_into_load_buffer(
                        stream,
                        &mut response_reader.buffer,
                        response_reader.read_buffer_bytes,
                    ) => {
                        if read? == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "server closed before completing response",
                            ));
                        }
                        drain_armed = false;
                    }
                    () = timeout_sleep.as_mut() => {
                        return Ok(self.timeout_outcome(outcome, measurement_started, in_flight));
                    }
                }
            }
        }

        outcome.measurement_elapsed = measurement_started.elapsed();
        flush_load_session_stats(stats, &mut session_stats);

        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_load_batch<S>(
        &self,
        stream: &mut S,
        buffer: &mut Vec<u8>,
        issued: u64,
        capacity: usize,
        stats: &Stats,
        stop: &AtomicBool,
        timeout_sleep: &mut Pin<&mut time::Sleep>,
    ) -> Result<io::Result<usize>, ()>
    where
        S: AsyncWrite + Unpin,
    {
        buffer.clear();
        let mut filled = 0;
        while filled < capacity
            && !stop.load(Ordering::Acquire)
            && self
                .requests
                .is_none_or(|requests| issued + (filled as u64) < requests)
            && !transfer_limit_reached(stats, self.transfer_bytes)
        {
            let request_index = issued + filled as u64;
            let command_id = self.next_id.wrapping_add(request_index);
            let synthetic_id = synthetic_request_id(
                self.next_id,
                self.client_index,
                request_index,
                self.total_clients,
                self.workload_policy,
            );
            if let Err(err) = append_load_workload_request(
                buffer,
                LoadWorkloadRequest {
                    command_id,
                    synthetic_id,
                    request_index,
                    mix: self.command_mix,
                    segments: self.segments.as_deref(),
                    client_index: self.client_index,
                    total_clients: self.total_clients,
                },
            ) {
                return Ok(Err(err));
            }
            filled += 1;
        }

        if filled != 0 {
            match await_with_reusable_timeout(
                timeout_sleep,
                self.drain_timeout,
                stream.write_all(buffer),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Ok(Err(err)),
                Err(()) => return Err(()),
            }
            stats.pipeline_batches.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Ok(filled))
    }
}

struct LoadResponseReader {
    buffer: Vec<u8>,
    start: usize,
    read_buffer_bytes: usize,
    max_response_bytes: usize,
}

fn response_message_id(line: &[u8]) -> Option<&[u8]> {
    let start = memchr::memchr(b'<', line)?;
    let end = memchr::memchr(b'>', &line[start..])?;
    Some(&line[start..=start + end])
}

fn bounded_response_len(response_len: usize, added: usize, max: usize) -> io::Result<usize> {
    let response_len = response_len.checked_add(added).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "response exceeded configured maximum",
        )
    })?;
    if response_len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response exceeded configured maximum",
        ));
    }
    Ok(response_len)
}

#[derive(Default)]
struct ActiveLoadResponse {
    framer: terminator::MultilineFramer,
    response_len: usize,
    multiline: bool,
}

impl LoadResponseReader {
    fn new(read_buffer_bytes: usize, max_response_bytes: usize) -> Self {
        let read_buffer_bytes = read_buffer_bytes.max(1);
        Self {
            buffer: Vec::with_capacity(read_buffer_bytes),
            start: 0,
            read_buffer_bytes,
            max_response_bytes,
        }
    }

    fn advance_response(
        &mut self,
        active: &mut ActiveLoadResponse,
        kind: RequestKind,
        expected_message_id: Option<&str>,
    ) -> io::Result<Option<usize>> {
        if !active.multiline
            && let Some((line_end, is_multiline)) =
                self.validate_initial_line(kind, expected_message_id)?
        {
            if !is_multiline {
                self.start += line_end;
                return Ok(Some(line_end));
            }
            active.response_len = line_end;
            self.start += line_end;
            active.multiline = true;
        }

        if active.multiline {
            let data = &self.buffer[self.start..];
            match active.framer.push(data) {
                terminator::MultilineFrameProgress::Complete(bounds) => {
                    let consumed = bounds.chunk_consumed().get();
                    let frame_len = bounded_response_len(
                        active.response_len,
                        consumed,
                        self.max_response_bytes,
                    )?;
                    self.start += consumed;
                    return Ok(Some(frame_len));
                }
                terminator::MultilineFrameProgress::NeedMore => {
                    active.response_len = bounded_response_len(
                        active.response_len,
                        data.len(),
                        self.max_response_bytes,
                    )?;
                    self.start = self.buffer.len();
                }
            }
        }

        Ok(None)
    }

    async fn read_response<R>(
        &mut self,
        stream: &mut R,
        kind: RequestKind,
        expected_message_id: Option<&str>,
    ) -> io::Result<usize>
    where
        R: AsyncRead + Unpin,
    {
        let mut active = ActiveLoadResponse::default();
        if let Some(frame_len) = self.advance_response(&mut active, kind, expected_message_id)? {
            return Ok(frame_len);
        }
        self.finish_response(stream, &mut active, kind, expected_message_id)
            .await
    }

    async fn finish_response<R>(
        &mut self,
        stream: &mut R,
        active: &mut ActiveLoadResponse,
        kind: RequestKind,
        expected_message_id: Option<&str>,
    ) -> io::Result<usize>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            self.compact_if_needed();
            let read =
                read_into_load_buffer(stream, &mut self.buffer, self.read_buffer_bytes).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed before completing response",
                ));
            }
            if let Some(frame_len) = self.advance_response(active, kind, expected_message_id)? {
                return Ok(frame_len);
            }
        }
    }

    fn validate_initial_line(
        &self,
        kind: RequestKind,
        expected_message_id: Option<&str>,
    ) -> io::Result<Option<(usize, bool)>> {
        let data = &self.buffer[self.start..];
        let initial = match protocol::ResponseInitial::parse(kind, data) {
            protocol::ResponseInitialParse::Complete(initial) => initial,
            protocol::ResponseInitialParse::NeedMore => return Ok(None),
            protocol::ResponseInitialParse::Invalid => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid server response initial line",
                ));
            }
        };
        let line_end = initial.line_end();
        if let Some(expected) = expected_message_id {
            let actual = initial
                .article()
                .map(|article| {
                    let range = article.message_id();
                    &data[range.start()..range.end()]
                })
                .or_else(|| response_message_id(&data[..line_end]))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response did not include a Message-ID",
                    )
                })?;
            if actual != expected.as_bytes() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response Message-ID did not match request",
                ));
            }
        }
        Ok(Some((
            line_end,
            initial.descriptor().framing().is_multiline(),
        )))
    }

    fn try_consume_response(
        &mut self,
        kind: RequestKind,
        expected_message_id: Option<&str>,
    ) -> io::Result<Option<usize>> {
        let Some((line_end, multiline)) = self.validate_initial_line(kind, expected_message_id)?
        else {
            return Ok(None);
        };
        let data = &self.buffer[self.start..];
        if !multiline {
            self.start += line_end;
            return Ok(Some(line_end));
        }

        let Some(block) = find_dot_terminated_block(data, line_end) else {
            bounded_response_len(0, data.len(), self.max_response_bytes)?;
            return Ok(None);
        };
        let consumed = block.block_end();
        bounded_response_len(0, consumed, self.max_response_bytes)?;
        self.start += consumed;
        Ok(Some(consumed))
    }

    fn compact_if_needed(&mut self) {
        if self.start == 0 {
            return;
        }
        if self.start == self.buffer.len() {
            self.buffer.clear();
            self.start = 0;
            return;
        }
        let spare = self.buffer.capacity().saturating_sub(self.buffer.len());
        let min_spare = self.read_buffer_bytes.min(MIN_LOAD_READ_SPARE_BYTES);
        if self.start >= self.read_buffer_bytes || spare < min_spare {
            let remaining = self.buffer.len() - self.start;
            self.buffer.copy_within(self.start.., 0);
            self.buffer.truncate(remaining);
            self.start = 0;
        }
    }
}

async fn read_into_load_buffer<R>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    read_chunk_bytes: usize,
) -> io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let len = buffer.len();
    let chunk_len = read_chunk_bytes.max(1);
    let spare_capacity = buffer.capacity().saturating_sub(len);
    if spare_capacity < chunk_len && spare_capacity < MIN_LOAD_READ_SPARE_BYTES {
        buffer.reserve(chunk_len);
    }
    let read_len = chunk_len.min(buffer.capacity().saturating_sub(len).max(1));
    poll_fn(|cx| {
        let mut read_buf = ReadBuf::uninit(&mut buffer.spare_capacity_mut()[..read_len]);
        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                let read = read_buf.filled().len();
                // `poll_read` initialized exactly `read` bytes in the spare capacity.
                unsafe {
                    buffer.set_len(len + read);
                }
                std::task::Poll::Ready(Ok(read))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

fn fetch_request(args: &FetchArgs) -> Result<Request<'static>, ClientError> {
    let request = args.request.ok_or(ClientError::MissingArticleSelector)?;
    match request {
        FetchRequestKind::Article => fetch_article_request(
            args,
            |message_id| Request::article(message_id),
            |selector| Request::article_selector(selector),
            Request::article_current,
        ),
        FetchRequestKind::Body => fetch_article_request(
            args,
            |message_id| Request::body(message_id),
            |selector| Request::body_selector(selector),
            Request::body_current,
        ),
        FetchRequestKind::Head => fetch_article_request(
            args,
            |message_id| Request::head(message_id),
            |selector| Request::head_selector(selector),
            Request::head_current,
        ),
        FetchRequestKind::Stat => fetch_article_request(
            args,
            |message_id| Request::stat(message_id),
            |selector| Request::stat_selector(selector),
            Request::stat_current,
        ),
        FetchRequestKind::ListActive => match args.wildmat.as_deref() {
            Some(wildmat) => {
                Request::list_active_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)
            }
            None => Ok(Request::list_active()),
        },
        FetchRequestKind::ListActiveTimes => match args.wildmat.as_deref() {
            Some(wildmat) => {
                Request::list_active_times_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)
            }
            None => Ok(Request::list_active_times()),
        },
        FetchRequestKind::ListNewsgroups => match args.wildmat.as_deref() {
            Some(wildmat) => {
                Request::list_newsgroups_wildmat(wildmat).map_err(|_| ClientError::InvalidWildmat)
            }
            None => Ok(Request::list_newsgroups()),
        },
        FetchRequestKind::ListOverviewFmt => Ok(Request::list_overview_fmt()),
        FetchRequestKind::ListHeaders => Ok(Request::list_headers()),
        FetchRequestKind::ListDistribPats => Ok(Request::list_distrib_pats()),
        FetchRequestKind::Group => fetch_group_request(args, |group| Request::group(group)),
        FetchRequestKind::Listgroup => fetch_listgroup_request(args),
        FetchRequestKind::Last => Ok(Request::last()),
        FetchRequestKind::Next => Ok(Request::next()),
        FetchRequestKind::Newgroups => fetch_newgroups_request(args),
        FetchRequestKind::Newnews => fetch_newnews_request(args),
        FetchRequestKind::Post => Ok(Request::post()),
        FetchRequestKind::Ihave => {
            fetch_message_id_request(args, |message_id| Request::ihave(message_id))
        }
        FetchRequestKind::Check => {
            fetch_message_id_request(args, |message_id| Request::check(message_id))
        }
        FetchRequestKind::Takethis => fetch_takethis_request(args),
        FetchRequestKind::AuthinfoUser => {
            fetch_authinfo_request(args, |value| Request::authinfo_user(value))
        }
        FetchRequestKind::AuthinfoPass => {
            fetch_authinfo_request(args, |value| Request::authinfo_pass(value))
        }
        FetchRequestKind::Starttls => Ok(Request::starttls()),
        FetchRequestKind::Over => match args.selector.as_deref() {
            Some(selector) => {
                Request::over(selector).map_err(|_| ClientError::InvalidArticleSelector)
            }
            None => Ok(Request::over_current()),
        },
        FetchRequestKind::Xover => match args.selector.as_deref() {
            Some(selector) => {
                Request::xover(selector).map_err(|_| ClientError::InvalidArticleSelector)
            }
            None => Ok(Request::xover_current()),
        },
        FetchRequestKind::Hdr => fetch_header_request(
            args,
            |header| {
                Request::hdr_current(header).map_err(crate::protocol::InvalidHeaderQuery::Header)
            },
            |header, selector| Request::hdr(header, selector),
        ),
        FetchRequestKind::Xhdr => fetch_header_request(
            args,
            |header| {
                Request::xhdr_current(header).map_err(crate::protocol::InvalidHeaderQuery::Header)
            },
            |header, selector| Request::xhdr(header, selector),
        ),
        FetchRequestKind::List => Ok(Request::list()),
        FetchRequestKind::Help => Ok(Request::help()),
        FetchRequestKind::Capabilities => match args.capability.as_deref() {
            Some(keyword) => Request::capabilities_keyword(keyword)
                .map_err(|_| ClientError::InvalidCapabilityKeyword),
            None => Ok(Request::capabilities()),
        },
        FetchRequestKind::Date => Ok(Request::date()),
        FetchRequestKind::ModeReader => Ok(Request::mode_reader()),
        FetchRequestKind::ModeStream => Ok(Request::mode_stream()),
        FetchRequestKind::Quit => Ok(Request::quit()),
    }
}

fn fetch_message_id_request<F>(args: &FetchArgs, build: F) -> Result<Request<'static>, ClientError>
where
    F: FnOnce(&str) -> Result<Request<'static>, protocol::InvalidMessageId>,
{
    let message_id = args
        .message_id
        .as_deref()
        .ok_or(ClientError::MissingMessageId)?;
    build(message_id).map_err(|_| ClientError::InvalidMessageId)
}

fn fetch_article_request<F, G, H>(
    args: &FetchArgs,
    build_message_id: F,
    build_selector: G,
    build_current: H,
) -> Result<Request<'static>, ClientError>
where
    F: FnOnce(&str) -> Result<Request<'static>, protocol::InvalidMessageId>,
    G: FnOnce(&str) -> Result<Request<'static>, protocol::InvalidArticleRef>,
    H: FnOnce() -> Request<'static>,
{
    if let Some(message_id) = args.message_id.as_deref() {
        return build_message_id(message_id).map_err(|_| ClientError::InvalidMessageId);
    }

    if let Some(selector) = args.selector.as_deref() {
        return build_selector(selector).map_err(|_| ClientError::InvalidArticleSelector);
    }

    Ok(build_current())
}

fn fetch_header_request<F, G>(
    args: &FetchArgs,
    build_current: F,
    build_selector: G,
) -> Result<Request<'static>, ClientError>
where
    F: FnOnce(&str) -> Result<Request<'static>, crate::protocol::InvalidHeaderQuery>,
    G: FnOnce(&str, &str) -> Result<Request<'static>, crate::protocol::InvalidHeaderQuery>,
{
    let header = args
        .header
        .as_deref()
        .ok_or(ClientError::MissingHeaderName)?;
    if let Some(selector) = args.selector.as_deref() {
        build_selector(header, selector).map_err(ClientError::from)
    } else {
        build_current(header).map_err(ClientError::from)
    }
}

fn fetch_group_request<F>(args: &FetchArgs, build: F) -> Result<Request<'static>, ClientError>
where
    F: FnOnce(&str) -> Result<Request<'static>, crate::protocol::InvalidGroupName>,
{
    let group = args.group.as_deref().ok_or(ClientError::MissingGroupName)?;
    build(group).map_err(|_| ClientError::InvalidGroupName)
}

fn fetch_listgroup_request(args: &FetchArgs) -> Result<Request<'static>, ClientError> {
    match (args.group.as_deref(), args.selector.as_deref()) {
        (Some(group), Some(range)) => {
            Request::listgroup_group_range(group, range).map_err(ClientError::from)
        }
        (Some(group), None) => Request::listgroup(group).map_err(|_| ClientError::InvalidGroupName),
        (None, Some(_)) => Err(ClientError::MissingGroupName),
        (None, None) => Ok(Request::listgroup_current()),
    }
}

fn fetch_newgroups_request(args: &FetchArgs) -> Result<Request<'static>, ClientError> {
    let date = args.date.as_deref().ok_or(ClientError::MissingDate)?;
    let time = args.time.as_deref().ok_or(ClientError::MissingTime)?;
    Request::newgroups(date, time, args.gmt).map_err(ClientError::from)
}

fn fetch_newnews_request(args: &FetchArgs) -> Result<Request<'static>, ClientError> {
    let wildmat = args.wildmat.as_deref().ok_or(ClientError::MissingWildmat)?;
    let date = args.date.as_deref().ok_or(ClientError::MissingDate)?;
    let time = args.time.as_deref().ok_or(ClientError::MissingTime)?;
    Request::newnews(wildmat, date, time, args.gmt).map_err(ClientError::from)
}

fn fetch_authinfo_request<F>(args: &FetchArgs, build: F) -> Result<Request<'static>, ClientError>
where
    F: FnOnce(&str) -> Result<Request<'static>, crate::protocol::InvalidAuthInfoValue>,
{
    let value = args
        .auth_value
        .as_deref()
        .ok_or(ClientError::MissingAuthInfoValue)?;
    build(value).map_err(ClientError::from)
}

fn fetch_takethis_request(args: &FetchArgs) -> Result<Request<'static>, ClientError> {
    let message_id = args
        .message_id
        .as_deref()
        .ok_or(ClientError::MissingMessageId)?;
    let article = article_bytes_from_args(args)?.ok_or(ClientError::MissingArticleBody)?;
    Request::takethis(message_id, article).map_err(|_| ClientError::InvalidMessageId)
}

fn article_bytes_from_args(args: &FetchArgs) -> Result<Option<Vec<u8>>, ClientError> {
    if let Some(path) = &args.article_file {
        return fs::read(path).map(Some).map_err(ClientError::Io);
    }
    Ok(args
        .article_body
        .as_ref()
        .map(|body| body.as_bytes().to_vec()))
}

fn validate_fetch_args(args: &FetchArgs) -> Result<(), ClientError> {
    if args.session.is_some()
        && (args.request.is_some()
            || args.capability.is_some()
            || args.article_body.is_some()
            || args.article_file.is_some())
    {
        return Err(ClientError::ConflictingArguments);
    }
    if args.article_body.is_some() && args.article_file.is_some() {
        return Err(ClientError::ConflictingArguments);
    }
    let article_input = args.article_body.is_some() || args.article_file.is_some();
    let article_command = matches!(
        args.request,
        Some(FetchRequestKind::Post | FetchRequestKind::Ihave | FetchRequestKind::Takethis)
    );
    if article_input && !article_command {
        return Err(ClientError::ConflictingArguments);
    }
    if args.capability.is_some() && args.request != Some(FetchRequestKind::Capabilities) {
        return Err(ClientError::ConflictingArguments);
    }
    if let Some(keyword) = args.capability.as_deref() {
        Request::capabilities_keyword(keyword)
            .map_err(|_| ClientError::InvalidCapabilityKeyword)?;
    }
    tls::validate_client_tls_args(
        args.tls,
        args.tls_insecure,
        args.tls_ca.as_deref(),
        args.tls_server_name.as_deref(),
    )?;
    Ok(())
}

enum SessionCommand {
    Execute(Request<'static>),
    PostArticle(Vec<u8>),
    IhaveArticle {
        message_id: MessageId<'static>,
        article: Vec<u8>,
    },
}

async fn scripted_session_response(args: &FetchArgs) -> Result<Vec<u8>, ClientError> {
    validate_fetch_args(args)?;
    let path = args
        .session
        .as_ref()
        .ok_or(ClientError::InvalidSession { line: 0 })?;
    let text = fs::read_to_string(path).map_err(ClientError::Io)?;
    let commands = parse_session_script(&text)?;
    let connection = connect_fetch_client(args).await?;
    let mut output = Vec::new();
    for command in commands {
        let response = match command {
            SessionCommand::Execute(request) => connection.execute(request).await?,
            SessionCommand::PostArticle(article) => {
                connection
                    .post_article(ArticleTransfer::from_owned(article))
                    .await?
            }
            SessionCommand::IhaveArticle {
                message_id,
                article,
            } => {
                connection
                    .ihave_article(message_id, ArticleTransfer::from_owned(article))
                    .await?
            }
        };
        output.extend_from_slice(response.as_bytes());
    }
    Ok(output)
}

fn parse_session_script(text: &str) -> Result<Vec<SessionCommand>, ClientError> {
    let mut commands = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let command = parse_session_line(line)
            .map_err(|_| ClientError::InvalidSession { line: index + 1 })?;
        commands.push(command);
    }
    if commands.is_empty() {
        return Err(ClientError::InvalidSession { line: 0 });
    }
    Ok(commands)
}

fn parse_session_line(line: &str) -> Result<SessionCommand, ()> {
    let mut parts = line.split_whitespace();
    let verb = parts.next().ok_or(())?.to_ascii_uppercase();
    let rest = parts.collect::<Vec<_>>();
    match verb.as_str() {
        "STARTTLS" => Err(()),
        "MODE" => match rest.as_slice() {
            ["READER"] | ["reader"] => Ok(SessionCommand::Execute(Request::mode_reader())),
            [mode] if mode.eq_ignore_ascii_case("READER") => {
                Ok(SessionCommand::Execute(Request::mode_reader()))
            }
            _ => Err(()),
        },
        "AUTHINFO" => parse_session_authinfo_line(line),
        "POST-ARTICLE" => {
            let [path] = rest.as_slice() else {
                return Err(());
            };
            Ok(SessionCommand::PostArticle(fs::read(path).map_err(|_| ())?))
        }
        "IHAVE-ARTICLE" => {
            let [message_id, path] = rest.as_slice() else {
                return Err(());
            };
            Ok(SessionCommand::IhaveArticle {
                message_id: MessageId::from_str_or_wrap(message_id).map_err(|_| ())?,
                article: fs::read(path).map_err(|_| ())?,
            })
        }
        "TAKETHIS" => {
            let [message_id, path] = rest.as_slice() else {
                return Err(());
            };
            let article = fs::read(path).map_err(|_| ())?;
            Ok(SessionCommand::Execute(
                Request::takethis(message_id, article).map_err(|_| ())?,
            ))
        }
        "CHECK" => {
            let [message_id] = rest.as_slice() else {
                return Err(());
            };
            Ok(SessionCommand::Execute(
                Request::check(message_id).map_err(|_| ())?,
            ))
        }
        "GROUP" => {
            let [group] = rest.as_slice() else {
                return Err(());
            };
            Ok(SessionCommand::Execute(
                Request::group(group).map_err(|_| ())?,
            ))
        }
        "ARTICLE" | "BODY" | "HEAD" | "STAT" => Ok(SessionCommand::Execute(
            session_article_command(&verb, &rest)?,
        )),
        "LAST" if rest.is_empty() => Ok(SessionCommand::Execute(Request::last())),
        "NEXT" if rest.is_empty() => Ok(SessionCommand::Execute(Request::next())),
        "DATE" if rest.is_empty() => Ok(SessionCommand::Execute(Request::date())),
        "HELP" if rest.is_empty() => Ok(SessionCommand::Execute(Request::help())),
        "QUIT" if rest.is_empty() => Ok(SessionCommand::Execute(Request::quit())),
        "LIST" => Ok(SessionCommand::Execute(session_list_command(&rest)?)),
        "LISTGROUP" => Ok(SessionCommand::Execute(session_listgroup_command(&rest)?)),
        "OVER" => match rest.as_slice() {
            [] => Ok(SessionCommand::Execute(Request::over_current())),
            [selector] => Ok(SessionCommand::Execute(
                Request::over(selector).map_err(|_| ())?,
            )),
            _ => Err(()),
        },
        "XOVER" => match rest.as_slice() {
            [] => Ok(SessionCommand::Execute(Request::xover_current())),
            [selector] => Ok(SessionCommand::Execute(
                Request::xover(selector).map_err(|_| ())?,
            )),
            _ => Err(()),
        },
        "HDR" => match rest.as_slice() {
            [header] => Ok(SessionCommand::Execute(
                Request::hdr_current(header).map_err(|_| ())?,
            )),
            [header, selector] => Ok(SessionCommand::Execute(
                Request::hdr(header, selector).map_err(|_| ())?,
            )),
            _ => Err(()),
        },
        "XHDR" => match rest.as_slice() {
            [header] => Ok(SessionCommand::Execute(
                Request::xhdr_current(header).map_err(|_| ())?,
            )),
            [header, selector] => Ok(SessionCommand::Execute(
                Request::xhdr(header, selector).map_err(|_| ())?,
            )),
            _ => Err(()),
        },
        "CAPABILITIES" => match rest.as_slice() {
            [] => Ok(SessionCommand::Execute(Request::capabilities())),
            [keyword] => Ok(SessionCommand::Execute(
                Request::capabilities_keyword(keyword).map_err(|_| ())?,
            )),
            _ => Err(()),
        },
        "NEWGROUPS" => Ok(SessionCommand::Execute(session_newgroups_command(&rest)?)),
        "NEWNEWS" => Ok(SessionCommand::Execute(session_newnews_command(&rest)?)),
        _ => Err(()),
    }
}

fn parse_session_authinfo_line(line: &str) -> Result<SessionCommand, ()> {
    let rest = line
        .split_once(char::is_whitespace)
        .map(|(_, rest)| rest.trim_start())
        .filter(|rest| !rest.is_empty())
        .ok_or(())?;
    let (kind, value) = rest
        .split_once(char::is_whitespace)
        .map(|(kind, value)| (kind, value.trim_start()))
        .ok_or(())?;
    if value.is_empty() {
        return Err(());
    }
    let request = match kind.to_ascii_uppercase().as_str() {
        "USER" => Request::authinfo_user(value).map_err(|_| ())?,
        "PASS" => Request::authinfo_pass(value).map_err(|_| ())?,
        _ => return Err(()),
    };
    Ok(SessionCommand::Execute(request))
}

fn session_article_command(verb: &str, rest: &[&str]) -> Result<Request<'static>, ()> {
    match (verb, rest) {
        ("ARTICLE", []) => Ok(Request::article_current()),
        ("BODY", []) => Ok(Request::body_current()),
        ("HEAD", []) => Ok(Request::head_current()),
        ("STAT", []) => Ok(Request::stat_current()),
        ("ARTICLE", [arg]) if arg.starts_with('<') || arg.contains('@') => {
            Request::article(arg).map_err(|_| ())
        }
        ("BODY", [arg]) if arg.starts_with('<') || arg.contains('@') => {
            Request::body(arg).map_err(|_| ())
        }
        ("HEAD", [arg]) if arg.starts_with('<') || arg.contains('@') => {
            Request::head(arg).map_err(|_| ())
        }
        ("STAT", [arg]) if arg.starts_with('<') || arg.contains('@') => {
            Request::stat(arg).map_err(|_| ())
        }
        ("ARTICLE", [arg]) => Request::article_selector(arg).map_err(|_| ()),
        ("BODY", [arg]) => Request::body_selector(arg).map_err(|_| ()),
        ("HEAD", [arg]) => Request::head_selector(arg).map_err(|_| ()),
        ("STAT", [arg]) => Request::stat_selector(arg).map_err(|_| ()),
        _ => Err(()),
    }
}

fn session_list_command(rest: &[&str]) -> Result<Request<'static>, ()> {
    match rest {
        [] => Ok(Request::list()),
        [keyword] if keyword.eq_ignore_ascii_case("ACTIVE") => Ok(Request::list_active()),
        [keyword, wildmat] if keyword.eq_ignore_ascii_case("ACTIVE") => {
            Request::list_active_wildmat(wildmat).map_err(|_| ())
        }
        [keyword] if keyword.eq_ignore_ascii_case("ACTIVE.TIMES") => {
            Ok(Request::list_active_times())
        }
        [keyword, wildmat] if keyword.eq_ignore_ascii_case("ACTIVE.TIMES") => {
            Request::list_active_times_wildmat(wildmat).map_err(|_| ())
        }
        [keyword] if keyword.eq_ignore_ascii_case("NEWSGROUPS") => Ok(Request::list_newsgroups()),
        [keyword, wildmat] if keyword.eq_ignore_ascii_case("NEWSGROUPS") => {
            Request::list_newsgroups_wildmat(wildmat).map_err(|_| ())
        }
        [keyword] if keyword.eq_ignore_ascii_case("OVERVIEW.FMT") => {
            Ok(Request::list_overview_fmt())
        }
        [keyword] if keyword.eq_ignore_ascii_case("HEADERS") => Ok(Request::list_headers()),
        [keyword] if keyword.eq_ignore_ascii_case("DISTRIB.PATS") => {
            Ok(Request::list_distrib_pats())
        }
        _ => Err(()),
    }
}

fn session_listgroup_command(rest: &[&str]) -> Result<Request<'static>, ()> {
    match rest {
        [] => Ok(Request::listgroup_current()),
        [group] => Request::listgroup(group).map_err(|_| ()),
        [group, range] => Request::listgroup_group_range(group, range).map_err(|_| ()),
        _ => Err(()),
    }
}

fn session_newgroups_command(rest: &[&str]) -> Result<Request<'static>, ()> {
    match rest {
        [date, time] => Request::newgroups(date, time, false).map_err(|_| ()),
        [date, time, gmt] if gmt.eq_ignore_ascii_case("GMT") => {
            Request::newgroups(date, time, true).map_err(|_| ())
        }
        _ => Err(()),
    }
}

fn session_newnews_command(rest: &[&str]) -> Result<Request<'static>, ()> {
    match rest {
        [wildmat, date, time] => Request::newnews(wildmat, date, time, false).map_err(|_| ()),
        [wildmat, date, time, gmt] if gmt.eq_ignore_ascii_case("GMT") => {
            Request::newnews(wildmat, date, time, true).map_err(|_| ())
        }
        _ => Err(()),
    }
}

fn map_client_error(err: ClientError) -> io::Error {
    match err {
        ClientError::Io(err) => err,
        ClientError::UnexpectedEof => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server closed before completing response",
        ),
        ClientError::ConnectionClosed => {
            io::Error::new(io::ErrorKind::BrokenPipe, "connection engine closed")
        }
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

fn client_request_for_command(
    command_id: u64,
    request_index: u64,
    mix: ClientCommandMix,
    selected_group: bool,
    segments: Option<&SegmentSet>,
    client_index: usize,
    total_clients: usize,
) -> io::Result<Request<'static>> {
    let kind = client_command_kind(command_id, mix);
    if selected_group
        && segments.is_none()
        && (1..=crate::protocol::MAX_ARTICLE_NUMBER).contains(&command_id)
    {
        return match kind {
            ClientCommandMix::Article => Request::article_number(command_id)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid article number")),
            ClientCommandMix::Body => Request::body_number(command_id)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid body number")),
            ClientCommandMix::Stat => Request::stat_number(command_id)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid article number")),
            ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
                unreachable!("client_command_kind should normalize command mixes")
            }
        };
    }

    let message_id = request_message_id_for_command(
        kind,
        command_id,
        request_index,
        segments,
        client_index,
        total_clients,
    )?;
    match kind {
        ClientCommandMix::Article => Ok(Request::Article {
            article_ref: ArticleRef::MessageId(message_id),
        }),
        ClientCommandMix::Body => Ok(Request::Body {
            article_ref: ArticleRef::MessageId(message_id),
        }),
        ClientCommandMix::Stat => Ok(Request::Stat {
            article_ref: ArticleRef::MessageId(message_id),
        }),
        ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
            unreachable!("client_command_kind should normalize command mixes")
        }
    }
}

struct LoadWorkloadRequest<'a> {
    command_id: u64,
    synthetic_id: u64,
    request_index: u64,
    mix: ClientCommandMix,
    segments: Option<&'a SegmentSet>,
    client_index: usize,
    total_clients: usize,
}

fn append_load_workload_request(
    buffer: &mut Vec<u8>,
    workload: LoadWorkloadRequest<'_>,
) -> io::Result<()> {
    let LoadWorkloadRequest {
        command_id,
        synthetic_id,
        request_index,
        mix,
        segments,
        client_index,
        total_clients,
    } = workload;
    let kind = client_command_kind(command_id, mix);
    let request_kind = request_kind_for_normalized_client_command(kind);
    if !request_kind.coordination().allows_throughput_pipeline() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "throughput pipeline cannot include a barrier or session-changing command",
        ));
    }
    match kind {
        ClientCommandMix::Article => buffer.extend_from_slice(b"ARTICLE "),
        ClientCommandMix::Body => buffer.extend_from_slice(b"BODY "),
        ClientCommandMix::Stat => buffer.extend_from_slice(b"STAT "),
        ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
            unreachable!("client_command_kind should normalize command mixes")
        }
    }

    if let Some(segments) = segments {
        let message_id = segment_for_request(segments, client_index, total_clients, request_index);
        buffer.extend_from_slice(message_id.as_str().as_bytes());
    } else {
        write!(buffer, "<bench.{synthetic_id}@nntpbench.local>")?;
    }
    buffer.extend_from_slice(CRLF);
    Ok(())
}

#[doc(hidden)]
pub fn bench_append_load_workload_request(
    buffer: &mut Vec<u8>,
    command_id: u64,
    request_index: u64,
    mix: ClientCommandMix,
) -> io::Result<()> {
    append_load_workload_request(
        buffer,
        LoadWorkloadRequest {
            command_id,
            synthetic_id: command_id,
            request_index,
            mix,
            segments: None,
            client_index: 0,
            total_clients: 1,
        },
    )
}

#[doc(hidden)]
pub fn bench_load_response_scan(buffer: &[u8], kind: RequestKind) -> io::Result<usize> {
    let mut owned = buffer.to_vec();
    bench_load_response_scan_in_place(&mut owned, kind)
}

#[doc(hidden)]
pub fn bench_load_response_scan_in_place(
    buffer: &mut Vec<u8>,
    kind: RequestKind,
) -> io::Result<usize> {
    bench_load_response_verify_inner(buffer, kind, None)
}

#[doc(hidden)]
pub fn bench_load_response_verify_in_place(
    buffer: &mut Vec<u8>,
    kind: RequestKind,
    expected: &str,
) -> io::Result<usize> {
    bench_load_response_verify_inner(buffer, kind, Some(expected))
}

/// Measure one direct-load receive using an already allocated buffer.
#[doc(hidden)]
pub async fn bench_load_read_capacity_in_place(
    source: &[u8],
    buffer: &mut Vec<u8>,
    read_chunk_bytes: usize,
) -> io::Result<(usize, usize)> {
    let mut reader = io::Cursor::new(source);
    let read = read_into_load_buffer(&mut reader, buffer, read_chunk_bytes).await?;
    Ok((read, buffer.capacity()))
}

/// Measure the streaming receive path used by the TCP load client.
#[doc(hidden)]
pub async fn bench_load_streaming_responses(
    source: &[u8],
    buffer: &mut Vec<u8>,
    read_chunk_bytes: usize,
    kind: RequestKind,
    responses: usize,
) -> io::Result<usize> {
    let mut source = io::Cursor::new(source);
    let mut reader = LoadResponseReader {
        buffer: std::mem::take(buffer),
        start: 0,
        read_buffer_bytes: read_chunk_bytes.max(1),
        max_response_bytes: usize::MAX,
    };
    reader.buffer.clear();
    let mut consumed = 0;
    let result = async {
        for _ in 0..responses {
            consumed += reader.read_response(&mut source, kind, None).await?;
        }
        Ok(consumed)
    }
    .await;
    *buffer = reader.buffer;
    result
}

fn bench_load_response_verify_inner(
    buffer: &mut Vec<u8>,
    kind: RequestKind,
    expected: Option<&str>,
) -> io::Result<usize> {
    let read_buffer_bytes = buffer.capacity().max(1);
    let mut reader = LoadResponseReader {
        buffer: std::mem::take(buffer),
        start: 0,
        read_buffer_bytes,
        max_response_bytes: usize::MAX,
    };
    let result = reader
        .try_consume_response(kind, expected)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete response"));
    *buffer = reader.buffer;
    result
}

fn request_kind_for_client_command(command_id: u64, mix: ClientCommandMix) -> RequestKind {
    request_kind_for_normalized_client_command(client_command_kind(command_id, mix))
}

fn request_kind_for_normalized_client_command(kind: ClientCommandMix) -> RequestKind {
    match kind {
        ClientCommandMix::Article => RequestKind::Article,
        ClientCommandMix::Body => RequestKind::Body,
        ClientCommandMix::Stat => RequestKind::Stat,
        ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
            unreachable!("client_command_kind should normalize command mixes")
        }
    }
}

#[doc(hidden)]
pub fn bench_client_request_for_command(
    command_id: u64,
    request_index: u64,
    mix: ClientCommandMix,
    selected_group: bool,
) -> io::Result<Request<'static>> {
    client_request_for_command(command_id, request_index, mix, selected_group, None, 0, 1)
}

#[doc(hidden)]
pub fn bench_client_segment_request_for_command(
    segment_message_id: MessageId<'static>,
    mix: ClientCommandMix,
) -> io::Result<Request<'static>> {
    match mix {
        ClientCommandMix::Article => Ok(Request::Article {
            article_ref: ArticleRef::MessageId(segment_message_id),
        }),
        ClientCommandMix::Body => Ok(Request::Body {
            article_ref: ArticleRef::MessageId(segment_message_id),
        }),
        ClientCommandMix::Stat => Ok(Request::Stat {
            article_ref: ArticleRef::MessageId(segment_message_id),
        }),
        ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
            unreachable!("client_command_kind should normalize command mixes")
        }
    }
}

fn request_message_id_for_command(
    kind: ClientCommandMix,
    command_id: u64,
    request_index: u64,
    segments: Option<&SegmentSet>,
    client_index: usize,
    total_clients: usize,
) -> io::Result<MessageId<'static>> {
    if let Some(segments) = segments {
        return Ok(segment_for_request(
            segments,
            client_index,
            total_clients,
            request_index,
        ));
    }

    match kind {
        ClientCommandMix::Article | ClientCommandMix::Body | ClientCommandMix::Stat => {}
        ClientCommandMix::Alternate | ClientCommandMix::Mixed => {
            unreachable!("client_command_kind should normalize command mixes")
        }
    };
    let mut message_id = arrayvec::ArrayString::<64>::new();
    write!(&mut message_id, "<bench.{command_id}@nntpbench.local>")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid synthetic message-id"))?;
    MessageId::from_shared(Arc::<str>::from(message_id.as_str()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid synthetic message-id"))
}

fn read_segments(path: &std::path::Path) -> io::Result<SegmentSet> {
    use std::io::BufRead as _;

    let file = fs::File::open(path)?;
    let mut reader = io::BufReader::new(file);
    let mut line_buf = Vec::with_capacity(512);
    let mut ids = Vec::new();
    let mut declared_sizes = Vec::new();
    let mut line_index = 0;

    loop {
        line_buf.clear();
        let read = reader.read_until(b'\n', &mut line_buf)?;
        if read == 0 {
            break;
        }
        line_index += 1;
        let line = trim_ascii_line(&line_buf);
        if line.is_empty() {
            continue;
        }

        let tab = memchr::memchr(b'\t', line).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid segment line {line_index}: expected SIZE<TAB>MSGID"),
            )
        })?;
        let declared_size = std::str::from_utf8(trim_ascii_line(&line[..tab]))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "segment size is not utf-8"))?
            .parse::<u64>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid segment size"))?;
        let msgid = trim_ascii_line(&line[tab + 1..]);
        let id = shared_message_id_from_bytes(msgid)?;
        declared_sizes.push(declared_size);
        ids.push(id);
    }

    if ids.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no segments found in {}", path.display()),
        ));
    }

    Ok(SegmentSet {
        ids: ids.into_boxed_slice(),
        declared_sizes: declared_sizes.into_boxed_slice(),
    })
}

fn shared_message_id_from_bytes(value: &[u8]) -> io::Result<MessageId<'static>> {
    let value = std::str::from_utf8(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "segment message-id is not utf-8",
        )
    })?;
    if value.starts_with('<') && value.ends_with('>') {
        return MessageId::from_shared(Arc::<str>::from(value))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid segment message-id"));
    }

    let mut normalized = arrayvec::ArrayString::<512>::new();
    write!(&mut normalized, "<{value}>")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "segment message-id too long"))?;
    MessageId::from_shared(Arc::<str>::from(normalized.as_str()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid segment message-id"))
}

fn trim_ascii_line(mut line: &[u8]) -> &[u8] {
    while matches!(line.last(), Some(b'\n' | b'\r' | b' ' | b'\t')) {
        line = &line[..line.len() - 1];
    }
    while matches!(line.first(), Some(b' ' | b'\t')) {
        line = &line[1..];
    }
    line
}

async fn connect_client_socket(
    addr: SocketAddr,
    nodelay: bool,
    recv_buffer: usize,
    send_buffer: usize,
) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if recv_buffer != 0 {
        socket.set_recv_buffer_size(socket_buffer_size_u32(recv_buffer)?)?;
    }
    if send_buffer != 0 {
        socket.set_send_buffer_size(socket_buffer_size_u32(send_buffer)?)?;
    }
    socket.set_nodelay(nodelay)?;
    socket.connect(addr).await
}

fn socket_buffer_size_u32(size: usize) -> io::Result<u32> {
    u32::try_from(size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket buffer size exceeds u32::MAX",
        )
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn optimize_server_socket(stream: &TcpStream, config: &ServerConfig) -> io::Result<()> {
    stream.set_nodelay(config.nodelay)?;

    let socket = SockRef::from(stream);
    if config.socket_recv_buffer != 0 {
        socket.set_recv_buffer_size(config.socket_recv_buffer)?;
    }
    if config.socket_send_buffer != 0 {
        socket.set_send_buffer_size(config.socket_send_buffer)?;
    }
    socket.set_linger(Some(TCP_LINGER_TIMEOUT))?;

    #[cfg(target_os = "linux")]
    {
        let _ = socket.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT));
        let _ = socket.set_tos_v4(TOS_THROUGHPUT);
    }

    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn read_greeting<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = [0_u8; protocol::MAX_INITIAL_RESPONSE_LINE_BYTES];
    let mut total = 0;
    loop {
        if total == buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "server greeting exceeded read buffer",
            ));
        }

        let read = stream.read(&mut buffer[total..]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "server closed before greeting",
            ));
        }

        total += read;
        match detect_bounded_response_line_end(
            &buffer[..total],
            protocol::MAX_INITIAL_RESPONSE_LINE_BYTES,
        ) {
            BoundedResponseLineStatus::CompleteAt(line_end) => {
                return validate_service_ready_greeting(&buffer[..line_end]);
            }
            BoundedResponseLineStatus::NeedMore => {}
            BoundedResponseLineStatus::Invalid => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server greeting missing CRLF terminator",
                ));
            }
            BoundedResponseLineStatus::TooLong => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server greeting exceeded RFC response-line limit",
                ));
            }
        }
    }
}

fn validate_service_ready_greeting(line: &[u8]) -> io::Result<()> {
    let protocol::ResponseFrameParse::Complete(frame) =
        protocol::ResponseFrame::parse(RequestKind::Unknown, line)
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server greeting is not a valid NNTP response line",
        ));
    };

    match frame.status().as_u16() {
        200 | 201 => Ok(()),
        400 | 502 => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server greeting reports service unavailable",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server greeting used an invalid status code",
        )),
    }
}

fn segment_for_request(
    segments: &SegmentSet,
    client_index: usize,
    total_clients: usize,
    request_id: u64,
) -> MessageId<'static> {
    segment_ref_for_request(segments, client_index, total_clients, request_id).clone()
}

fn segment_ref_for_request(
    segments: &SegmentSet,
    client_index: usize,
    total_clients: usize,
    request_id: u64,
) -> &MessageId<'static> {
    let index =
        (client_index + (request_id as usize).wrapping_mul(total_clients)) % segments.ids.len();
    &segments.ids[index]
}

fn client_command_kind(id: u64, mix: ClientCommandMix) -> ClientCommandMix {
    match mix {
        ClientCommandMix::Alternate if id.is_multiple_of(2) => ClientCommandMix::Body,
        ClientCommandMix::Alternate => ClientCommandMix::Article,
        ClientCommandMix::Mixed => match id % 3 {
            0 => ClientCommandMix::Article,
            1 => ClientCommandMix::Body,
            _ => ClientCommandMix::Stat,
        },
        command => command,
    }
}

fn transfer_limit_reached(stats: &Stats, transfer_bytes: u64) -> bool {
    transfer_bytes != 0 && stats.bytes_sent.load(Ordering::Relaxed) >= transfer_bytes
}

fn flush_load_session_stats(stats: &Stats, session_stats: &mut SessionStats) {
    if session_stats.commands == 0 {
        return;
    }
    stats
        .commands
        .fetch_add(session_stats.commands, Ordering::Relaxed);
    stats
        .article_requests
        .fetch_add(session_stats.article_requests, Ordering::Relaxed);
    stats
        .body_requests
        .fetch_add(session_stats.body_requests, Ordering::Relaxed);
    *session_stats = SessionStats::default();
}

fn requests_for_connection(total: Option<u64>, connections: usize, index: usize) -> Option<u64> {
    let total = total?;
    let base = total / connections as u64;
    let remainder = total % connections as u64;
    Some(base + u64::from((index as u64) < remainder))
}

#[cfg(test)]
mod request_budget_tests {
    use super::requests_for_connection;

    #[test]
    fn finite_zero_quota_is_finished_not_unlimited() {
        assert_eq!(requests_for_connection(Some(10), 16, 10), Some(0));
    }

    #[test]
    fn finite_quotas_conserve_requests() {
        for total in 1..=64 {
            for connections in 1..=16 {
                let assigned: u64 = (0..connections)
                    .map(|index| requests_for_connection(Some(total), connections, index).unwrap())
                    .sum();
                assert_eq!(assigned, total);
            }
        }
    }

    #[test]
    fn unlimited_budget_is_explicit() {
        assert_eq!(requests_for_connection(None, 16, 10), None);
    }
}

enum SessionWriter<W> {
    Direct(W),
    Paced(Box<PacedWriter<W>>),
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SessionWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(writer) => Pin::new(writer).poll_write(cx, buf),
            Self::Paced(writer) => Pin::new(&mut **writer).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(writer) => Pin::new(writer).poll_write_vectored(cx, bufs),
            Self::Paced(writer) => Pin::new(&mut **writer).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct(writer) => writer.is_write_vectored(),
            Self::Paced(writer) => writer.is_write_vectored(),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(writer) => Pin::new(writer).poll_flush(cx),
            Self::Paced(writer) => Pin::new(&mut **writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(writer) => Pin::new(writer).poll_shutdown(cx),
            Self::Paced(writer) => Pin::new(&mut **writer).poll_shutdown(cx),
        }
    }
}

fn wrap_session_writer<W>(writer: W, config: &ServerConfig) -> SessionWriter<W> {
    if config.has_rate_limit() {
        SessionWriter::Paced(Box::new(PacedWriter::new(
            writer,
            config.aggregate_pacer.clone(),
            config.per_conn_mbps,
            pacing_chunk_bytes(config.max_mbps, config.per_conn_mbps),
        )))
    } else {
        SessionWriter::Direct(writer)
    }
}

trait CorkControl<W> {
    fn set_cork(&self, writer: &W, cork: bool) -> io::Result<()>;

    #[cfg(target_os = "linux")]
    fn sendfile_stream<'a>(&self, _writer: &'a W) -> Option<&'a TcpStream> {
        None
    }
}

struct TcpCork;

impl CorkControl<SessionWriter<tokio::net::tcp::WriteHalf<'_>>> for TcpCork {
    fn set_cork(
        &self,
        writer: &SessionWriter<tokio::net::tcp::WriteHalf<'_>>,
        cork: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let SessionWriter::Direct(writer) = writer {
            SockRef::from(writer.as_ref()).set_tcp_cork(cork)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (writer, cork);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn sendfile_stream<'a>(
        &self,
        writer: &'a SessionWriter<tokio::net::tcp::WriteHalf<'_>>,
    ) -> Option<&'a TcpStream> {
        match writer {
            SessionWriter::Direct(writer) => Some(writer.as_ref()),
            SessionWriter::Paced(_) => None,
        }
    }
}

#[cfg(target_os = "linux")]
struct KtlsCork;

#[cfg(target_os = "linux")]
impl CorkControl<SessionWriter<KtlsWriteHalf<'_>>> for KtlsCork {
    fn set_cork(&self, writer: &SessionWriter<KtlsWriteHalf<'_>>, cork: bool) -> io::Result<()> {
        if let SessionWriter::Direct(writer) = writer {
            SockRef::from(writer.as_tcp_stream()).set_tcp_cork(cork)?;
        }
        Ok(())
    }

    fn sendfile_stream<'a>(
        &self,
        writer: &'a SessionWriter<KtlsWriteHalf<'_>>,
    ) -> Option<&'a TcpStream> {
        match writer {
            SessionWriter::Direct(writer) => Some(writer.as_tcp_stream()),
            SessionWriter::Paced(_) => None,
        }
    }
}

struct NoopCork;

impl<W> CorkControl<W> for NoopCork {
    fn set_cork(&self, _writer: &W, _cork: bool) -> io::Result<()> {
        Ok(())
    }
}

pub async fn serve_session(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<ServerConfig>,
    stats: Arc<Stats>,
) -> io::Result<()> {
    let mut session_stats = SessionStats::default();
    let (reader, writer) = stream.split();
    let writer = wrap_session_writer(writer, &config);
    let result = serve_session_parts(
        reader,
        writer,
        TcpCork,
        peer_addr,
        config,
        &stats,
        &mut session_stats,
    )
    .await;
    stats.publish_session_delta(&mut session_stats);
    result
}

pub async fn serve_tls_session(
    stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    config: Arc<ServerConfig>,
    stats: Arc<Stats>,
) -> io::Result<()> {
    let mut session_stats = SessionStats::default();
    let result = async {
        match acceptor.accept(stream).await? {
            #[cfg(target_os = "linux")]
            ServerTlsStream::Ktls(mut ktls) => {
                let (reader, writer) = ktls.split();
                let writer = wrap_session_writer(writer, &config);
                serve_session_parts(
                    reader,
                    writer,
                    KtlsCork,
                    peer_addr,
                    config,
                    &stats,
                    &mut session_stats,
                )
                .await
            }
            ServerTlsStream::Unbuffered(unbuf) => {
                let (reader, writer) = tokio::io::split(unbuf);
                let writer = wrap_session_writer(writer, &config);
                serve_session_parts(
                    reader,
                    writer,
                    NoopCork,
                    peer_addr,
                    config,
                    &stats,
                    &mut session_stats,
                )
                .await
            }
        }
    }
    .await;
    stats.publish_session_delta(&mut session_stats);
    result
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn serve_session_parts<R, W, C>(
    reader: R,
    mut writer: W,
    cork_control: C,
    _peer_addr: SocketAddr,
    config: Arc<ServerConfig>,
    stats: &Stats,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    let mut reader = BufReader::with_capacity(SERVER_READER_CAPACITY, reader);
    let max_pipeline_depth = config.max_pipeline_depth.min(MAX_SERVER_PIPELINE_DEPTH);
    let mut command_line = [0; MAX_COMMAND_LINE_BYTES];
    let mut command_lines = Some(CommandLineBatch::with_capacity(max_pipeline_depth));
    let mut command_batch: Box<CommandBatch> = Box::default();
    let mut pending_write = config.pending_write_pool.acquire();
    let mut article_path = PathBuf::new();
    let mut session_state = SessionState::default();
    let mut session_rng = config.next_session_rng();
    let mut response_buffer = config.generated_response_buffer_pool.acquire();
    let mut aux_response_buffer = Vec::new();
    let mut latency_sleep = config
        .has_response_latency()
        .then(|| Box::pin(time::sleep(Duration::ZERO)));

    send_greeting(&mut writer, &config, session_stats).await?;

    loop {
        if !read_command_batch(
            &mut reader,
            &mut command_line,
            command_lines.as_mut(),
            &mut command_batch,
            max_pipeline_depth,
        )
        .await?
        {
            break;
        }

        if let Some(sleep) = latency_sleep.as_mut() {
            let delay = session_rng.response_delay(config.latency_ms, config.latency_jitter_ms);
            if !delay.is_zero() {
                sleep.as_mut().reset(time::Instant::now() + delay);
                sleep.as_mut().await;
            }
        }

        // Keep short response prefixes and tails in the batch's TCP packets.
        if !config.flush {
            cork_control.set_cork(&writer, true)?;
        }
        let should_close = process_command_batch(
            &command_batch,
            command_lines.as_ref(),
            &config,
            session_stats,
            &mut writer,
            &cork_control,
            &mut pending_write,
            &mut article_path,
            &mut session_state,
            &mut session_rng,
            &mut response_buffer,
            &mut aux_response_buffer,
        )
        .await?
        .should_close();
        if !config.flush {
            cork_control.set_cork(&writer, false)?;
        }
        stats.publish_session_delta(session_stats);
        if should_close {
            return Ok(());
        }
    }

    flush_session_writer(&mut writer, &mut pending_write, &config).await?;

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchOutcome {
    Continue,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixtureGroup {
    AltTest,
    CompLangRust,
    EmptyTest,
}

#[derive(Debug, Clone)]
enum SelectedGroup {
    Fixture(FixtureGroup),
    Indexed(Arc<str>),
}

#[derive(Debug)]
struct ArticleStoreIndex {
    groups: BTreeMap<Arc<str>, ArticleStoreGroup>,
    articles_by_number: BTreeMap<u64, ArticleStoreEntry>,
    articles_by_message_id: HashMap<Arc<str>, u64>,
}

#[derive(Debug)]
struct ArticleStoreGroup {
    article_numbers: Box<[u64]>,
    active_time: u64,
}

#[derive(Debug)]
struct ArticleStoreEntry {
    message_id: Arc<str>,
    newsgroups: Box<[Arc<str>]>,
    date_key: Option<u64>,
    subject: Box<[u8]>,
    from: Box<[u8]>,
    date: Box<[u8]>,
    references: Box<[u8]>,
    overview_bytes: u64,
    overview_lines: u64,
}

#[derive(Debug, Default)]
struct SessionState {
    group_selected: bool,
    selected_group: Option<SelectedGroup>,
    current_article: Option<u64>,
}

impl SessionState {
    fn article_count(&self, index: Option<&ArticleStoreIndex>) -> u64 {
        self.selected_group
            .as_ref()
            .map(|group| group.article_count(index))
            .unwrap_or(FixtureGroup::AltTest.article_count())
    }

    fn current_group_articles<'a>(
        &'a self,
        index: Option<&'a ArticleStoreIndex>,
    ) -> Option<&'a [u64]> {
        self.selected_group
            .as_ref()
            .and_then(|group| group.article_numbers(index))
    }

    fn selected_group_name<'a>(&'a self, index: Option<&'a ArticleStoreIndex>) -> Option<&'a str> {
        self.selected_group
            .as_ref()
            .and_then(|group| group.group_name(index))
    }

    fn current_group_contains(&self, article_id: u64, index: Option<&ArticleStoreIndex>) -> bool {
        self.current_group_articles(index)
            .is_some_and(|articles| articles.binary_search(&article_id).is_ok())
    }

    fn current_group_previous_article(
        &self,
        article_id: u64,
        index: Option<&ArticleStoreIndex>,
    ) -> Option<u64> {
        let articles = self.current_group_articles(index)?;
        let position = articles.binary_search(&article_id).ok()?;
        position
            .checked_sub(1)
            .and_then(|idx| articles.get(idx).copied())
    }

    fn current_group_next_article(
        &self,
        article_id: u64,
        index: Option<&ArticleStoreIndex>,
    ) -> Option<u64> {
        let articles = self.current_group_articles(index)?;
        let position = articles.binary_search(&article_id).ok()?;
        articles.get(position + 1).copied()
    }
}

impl SelectedGroup {
    fn article_count(&self, index: Option<&ArticleStoreIndex>) -> u64 {
        self.article_numbers(index)
            .map_or(0, |articles| articles.len() as u64)
    }

    fn article_numbers<'a>(&'a self, index: Option<&'a ArticleStoreIndex>) -> Option<&'a [u64]> {
        match self {
            Self::Fixture(group) => Some(group.article_numbers()),
            Self::Indexed(group_name) => index?
                .groups
                .get(group_name)
                .map(|group| group.article_numbers.as_ref()),
        }
    }

    fn group_name<'a>(&'a self, index: Option<&'a ArticleStoreIndex>) -> Option<&'a str> {
        match self {
            Self::Fixture(group) => Some(group.name()),
            Self::Indexed(group_name) => index?.groups.get(group_name).map(|_| group_name.as_ref()),
        }
    }
}

impl BatchOutcome {
    const fn should_close(self) -> bool {
        matches!(self, Self::Close)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn send_greeting<W>(
    writer: &mut W,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(GREETING).await?;
    session_stats.bytes_sent += GREETING.len() as u64;
    flush_writer_if_needed(writer, config.flush).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[allow(clippy::too_many_arguments)]
async fn process_command_batch<W, C>(
    command_batch: &CommandBatch,
    command_lines: Option<&CommandLineBatch>,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    article_path: &mut PathBuf,
    session_state: &mut SessionState,
    session_rng: &mut SessionRng,
    response_buffer: &mut Vec<u8>,
    aux_response_buffer: &mut Vec<u8>,
) -> io::Result<BatchOutcome>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    session_stats.pipeline_batches += u64::from(command_batch.len() > 1);

    let mut command_index = 0;
    while command_index < command_batch.len() {
        if let Some(command_lines) = command_lines {
            let batched = write_batched_message_id_article_responses(
                &command_batch[command_index..],
                command_lines,
                config,
                session_stats,
                writer,
                cork_control,
                pending_write,
                response_buffer,
            )
            .await?;
            if batched != 0 {
                #[cfg(all(feature = "coz", target_os = "linux"))]
                for _ in 0..batched {
                    coz::progress!("server.command");
                }
                command_index += batched;
                continue;
            }
        }

        let command = &command_batch[command_index];
        let should_close = handle_command(
            command,
            command_lines,
            config,
            session_stats,
            writer,
            cork_control,
            pending_write,
            article_path,
            session_state,
            session_rng,
            response_buffer,
            aux_response_buffer,
        )
        .await?;
        #[cfg(all(feature = "coz", target_os = "linux"))]
        coz::progress!("server.command");
        if should_close {
            flush_session_writer(writer, pending_write, config).await?;
            return Ok(BatchOutcome::Close);
        }
        command_index += 1;
    }

    flush_session_writer(writer, pending_write, config).await?;
    Ok(BatchOutcome::Continue)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[allow(clippy::too_many_arguments)]
async fn handle_command<W, C>(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    article_path: &mut PathBuf,
    session_state: &mut SessionState,
    session_rng: &mut SessionRng,
    response_buffer: &mut Vec<u8>,
    aux_response_buffer: &mut Vec<u8>,
) -> io::Result<bool>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    session_stats.commands += 1;

    match command.kind {
        RequestKind::Article => {
            session_stats.article_requests += 1;
            if let Some(response) =
                article_selector_error(command, command_lines, session_state, config, true)
            {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if config.miss_rate > 0.0 && session_rng.should_miss(config.miss_rate) {
                write_response(
                    writer,
                    pending_write,
                    b"430 No such article\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            if config.article_dir.is_some() {
                let message_id = command_lines.and_then(|lines| command_message_id(command, lines));
                let article_id = if message_id.is_some() {
                    command.article_id
                } else {
                    command.article_id.or(session_state.current_article)
                };
                if write_stored_article_response(
                    writer,
                    pending_write,
                    config,
                    StoredArticleResponseRequest {
                        kind: RequestKind::Article,
                        article_id,
                        message_id: message_id.as_ref(),
                    },
                    session_stats,
                    article_path,
                )
                .await?
                {
                    if let Some(article_id) = command.article_id {
                        session_state.current_article = Some(article_id);
                    }
                    return Ok(false);
                }
                write_response(
                    writer,
                    pending_write,
                    article_not_found_response(article_id, message_id.as_ref()),
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            if let Some(message_id) =
                command_lines.and_then(|lines| command_message_id(command, lines))
            {
                write_message_id_article_response(
                    writer,
                    cork_control,
                    pending_write,
                    response_buffer,
                    &message_id,
                    config,
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            let article_id = command
                .article_id
                .or(session_state.current_article)
                .unwrap_or(1);
            session_state.current_article = Some(article_id);
            if article_id == 1 {
                write_static_response(
                    writer,
                    cork_control,
                    pending_write,
                    config.article_response(),
                    #[cfg(target_os = "linux")]
                    config.article_response_memfd(),
                    session_stats,
                )
                .await?;
            } else {
                let response =
                    build_selected_article_response_into(response_buffer, article_id, config);
                write_response(writer, pending_write, response, session_stats).await?;
            }
            Ok(false)
        }
        RequestKind::Head => {
            session_stats.article_requests += 1;
            if let Some(response) =
                article_selector_error(command, command_lines, session_state, config, true)
            {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if config.miss_rate > 0.0 && session_rng.should_miss(config.miss_rate) {
                write_response(
                    writer,
                    pending_write,
                    b"430 No such article\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            if let Some(message_id) =
                command_lines.and_then(|lines| command_message_id(command, lines))
            {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Head,
                            article_id: None,
                            message_id: Some(&message_id),
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    return Ok(false);
                }
                if config.article_dir.is_some() {
                    write_response(
                        writer,
                        pending_write,
                        article_not_found_response(None, Some(&message_id)),
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                if contains_subslice(message_id.as_str().as_bytes(), b"missing") {
                    write_response(
                        writer,
                        pending_write,
                        b"430 no article with that message-id\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                let response = build_message_id_head_response_into(response_buffer, &message_id);
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            let article_id = command
                .article_id
                .or(session_state.current_article)
                .unwrap_or(1);
            session_state.current_article = Some(article_id);
            if article_id == 1 {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Head,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                write_response(writer, pending_write, config.head_response(), session_stats)
                    .await?;
            } else {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Head,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                let response = build_selected_head_response_into(response_buffer, article_id);
                write_response(writer, pending_write, response, session_stats).await?;
            }
            session_state.current_article = Some(article_id);
            Ok(false)
        }
        RequestKind::Stat => {
            session_stats.article_requests += 1;
            if let Some(response) =
                article_selector_error(command, command_lines, session_state, config, true)
            {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if config.miss_rate > 0.0 && session_rng.should_miss(config.miss_rate) {
                write_response(
                    writer,
                    pending_write,
                    b"430 No such article\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            if let Some(message_id) =
                command_lines.and_then(|lines| command_message_id(command, lines))
            {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Stat,
                            article_id: None,
                            message_id: Some(&message_id),
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    return Ok(false);
                }
                if config.article_dir.is_some() {
                    write_response(
                        writer,
                        pending_write,
                        article_not_found_response(None, Some(&message_id)),
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                if contains_subslice(message_id.as_str().as_bytes(), b"missing") {
                    write_response(
                        writer,
                        pending_write,
                        b"430 no article with that message-id\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                let response = build_message_id_stat_response_into(response_buffer, &message_id);
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            let article_id = command
                .article_id
                .or(session_state.current_article)
                .unwrap_or(1);
            session_state.current_article = Some(article_id);
            if article_id == 1 {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Stat,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                write_response(writer, pending_write, config.stat_response(), session_stats)
                    .await?;
            } else {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Stat,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                let response = build_selected_stat_response_into(response_buffer, article_id);
                write_response(writer, pending_write, response, session_stats).await?;
            }
            session_state.current_article = Some(article_id);
            Ok(false)
        }
        RequestKind::Body => {
            session_stats.body_requests += 1;
            if let Some(response) =
                article_selector_error(command, command_lines, session_state, config, true)
            {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if config.miss_rate > 0.0 && session_rng.should_miss(config.miss_rate) {
                write_response(
                    writer,
                    pending_write,
                    b"430 No such article\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            if let Some(message_id) =
                command_lines.and_then(|lines| command_message_id(command, lines))
            {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Body,
                            article_id: None,
                            message_id: Some(&message_id),
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    return Ok(false);
                }
                if config.article_dir.is_some() {
                    write_response(
                        writer,
                        pending_write,
                        article_not_found_response(None, Some(&message_id)),
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                if contains_subslice(message_id.as_str().as_bytes(), b"missing") {
                    write_response(
                        writer,
                        pending_write,
                        b"430 no article with that message-id\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                }
                write_body_response_vectored(
                    writer,
                    cork_control,
                    pending_write,
                    response_buffer,
                    0,
                    message_id.as_str(),
                    config,
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            let article_id = command
                .article_id
                .or(session_state.current_article)
                .unwrap_or(1);
            session_state.current_article = Some(article_id);
            if article_id == 1 {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Body,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                write_static_response(
                    writer,
                    cork_control,
                    pending_write,
                    config.body_response(),
                    #[cfg(target_os = "linux")]
                    config.body_response_memfd(),
                    session_stats,
                )
                .await?;
            } else {
                if config.article_dir.is_some()
                    && write_stored_article_response(
                        writer,
                        pending_write,
                        config,
                        StoredArticleResponseRequest {
                            kind: RequestKind::Body,
                            article_id: Some(article_id),
                            message_id: None,
                        },
                        session_stats,
                        article_path,
                    )
                    .await?
                {
                    session_state.current_article = Some(article_id);
                    return Ok(false);
                }
                let mut message_id = arrayvec::ArrayString::<64>::new();
                write!(&mut message_id, "<article.{article_id}@nntpbench.local>")
                    .expect("write to ArrayString cannot fail");
                write_body_response_vectored(
                    writer,
                    cork_control,
                    pending_write,
                    response_buffer,
                    article_id,
                    &message_id,
                    config,
                    session_stats,
                )
                .await?;
            }
            session_state.current_article = Some(article_id);
            Ok(false)
        }
        RequestKind::List => {
            write_response(writer, pending_write, LIST_RESPONSE, session_stats).await?;
            Ok(false)
        }
        RequestKind::ListActive => {
            let args = list_variant_wildmat_args(
                RequestKind::ListActive,
                command_args(command, command_lines).unwrap_or_default(),
            );
            if let Some(index) = config.article_index() {
                let response =
                    list_active_response_for_index_into(aux_response_buffer, args, index);
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    list_active_response(args),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::ListActiveTimes => {
            let args = list_variant_wildmat_args(
                RequestKind::ListActiveTimes,
                command_args(command, command_lines).unwrap_or_default(),
            );
            if let Some(index) = config.article_index() {
                let response =
                    list_active_times_response_for_index_into(aux_response_buffer, args, index);
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    list_active_times_response(args),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::ListNewsgroups => {
            let args = list_variant_wildmat_args(
                RequestKind::ListNewsgroups,
                command_args(command, command_lines).unwrap_or_default(),
            );
            if let Some(index) = config.article_index() {
                let response =
                    list_newsgroups_response_for_index_into(aux_response_buffer, args, index);
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    list_newsgroups_response(args),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::ListOverviewFmt => {
            write_response(
                writer,
                pending_write,
                LIST_OVERVIEW_FMT_RESPONSE,
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::ListHeaders => {
            write_response(writer, pending_write, LIST_HEADERS_RESPONSE, session_stats).await?;
            Ok(false)
        }
        RequestKind::ListDistribPats => {
            write_response(
                writer,
                pending_write,
                LIST_DISTRIB_PATS_RESPONSE,
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::Group => {
            let args = command_args(command, command_lines).unwrap_or_default();
            let response = if let Some(index) = config.article_index() {
                let Some(response) =
                    group_response_for_args_with_index_into(aux_response_buffer, args, index)
                else {
                    write_response(
                        writer,
                        pending_write,
                        b"411 no such newsgroup\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                };
                let group_name = std::str::from_utf8(args).unwrap_or_default().trim();
                session_state.group_selected = true;
                if let Some(articles) = index.article_numbers_for_group(group_name) {
                    session_state.selected_group =
                        Some(SelectedGroup::Indexed(Arc::from(group_name.to_string())));
                    session_state.current_article = articles.first().copied();
                } else if let Some(group) = fixture_group_from_name(args) {
                    session_state.selected_group = Some(SelectedGroup::Fixture(group));
                    session_state.current_article = group.first_article();
                }
                response.as_bytes()
            } else {
                let Some(group) = fixture_group_from_name(args) else {
                    write_response(
                        writer,
                        pending_write,
                        b"411 no such newsgroup\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                };
                session_state.group_selected = true;
                session_state.selected_group = Some(SelectedGroup::Fixture(group));
                session_state.current_article = group.first_article();
                group_response_for_group(group)
            };
            write_response(writer, pending_write, response, session_stats).await?;
            Ok(false)
        }
        RequestKind::ListGroup => {
            let args = command_args(command, command_lines).unwrap_or_default();
            if let Some(response) = listgroup_state_error(args, session_state) {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if let Some(index) = config.article_index() {
                let current_group = session_state
                    .selected_group_name(Some(index))
                    .map(str::to_string);
                let current_group_ref = current_group.as_deref();
                let Some(response) = listgroup_response_for_args_with_index_into(
                    aux_response_buffer,
                    args,
                    current_group_ref,
                    index,
                ) else {
                    write_response(
                        writer,
                        pending_write,
                        b"411 no such newsgroup\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                };
                let group_name = listgroup_explicit_group_arg(args)
                    .and_then(|group| std::str::from_utf8(group).ok())
                    .map(str::trim)
                    .filter(|group| !group.is_empty())
                    .or(current_group_ref)
                    .unwrap_or("alt.test");
                session_state.group_selected = true;
                if let Some(articles) = index.article_numbers_for_group(group_name) {
                    session_state.selected_group =
                        Some(SelectedGroup::Indexed(Arc::from(group_name.to_string())));
                    session_state.current_article = articles.first().copied();
                } else if let Some(group) = fixture_group_from_name(group_name.as_bytes()) {
                    session_state.selected_group = Some(SelectedGroup::Fixture(group));
                    session_state.current_article = group.first_article();
                }
                write_response(writer, pending_write, response.as_bytes(), session_stats).await?;
            } else {
                let current_group = match session_state.selected_group.as_ref() {
                    Some(SelectedGroup::Fixture(group)) => Some(*group),
                    _ => None,
                };
                let group =
                    listgroup_selected_group(args, current_group).unwrap_or(FixtureGroup::AltTest);
                session_state.group_selected = true;
                session_state.selected_group = Some(SelectedGroup::Fixture(group));
                session_state.current_article = group.first_article();
                write_response(
                    writer,
                    pending_write,
                    listgroup_response_for_args(args, Some(group)),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::Last => {
            if !session_state.group_selected {
                write_response(
                    writer,
                    pending_write,
                    b"412 no newsgroup selected\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            let Some(current_article) = session_state.current_article else {
                write_response(
                    writer,
                    pending_write,
                    b"420 no current article selected\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            };
            let previous_article = if let Some(index) = config.article_index() {
                let Some(previous_article) =
                    session_state.current_group_previous_article(current_article, Some(index))
                else {
                    write_response(
                        writer,
                        pending_write,
                        b"422 no previous article in this group\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                };
                previous_article
            } else if current_article <= 1 {
                write_response(
                    writer,
                    pending_write,
                    b"422 no previous article in this group\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            } else {
                session_state
                    .current_group_previous_article(current_article, None)
                    .unwrap_or(current_article - 1)
            };
            session_state.current_article = Some(previous_article);
            let response = if let Some(index) = config.article_index() {
                build_navigation_article_response_into(response_buffer, index, previous_article)?
            } else {
                last_response_for_article(previous_article)
            };
            write_response(writer, pending_write, response, session_stats).await?;
            Ok(false)
        }
        RequestKind::Next => {
            if !session_state.group_selected {
                write_response(
                    writer,
                    pending_write,
                    b"412 no newsgroup selected\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            }
            let Some(current_article) = session_state.current_article else {
                write_response(
                    writer,
                    pending_write,
                    b"420 no current article selected\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            };
            let next_article = if let Some(index) = config.article_index() {
                let Some(next_article) =
                    session_state.current_group_next_article(current_article, Some(index))
                else {
                    write_response(
                        writer,
                        pending_write,
                        b"421 no next article in this group\r\n",
                        session_stats,
                    )
                    .await?;
                    return Ok(false);
                };
                next_article
            } else if current_article >= session_state.article_count(None) {
                write_response(
                    writer,
                    pending_write,
                    b"421 no next article in this group\r\n",
                    session_stats,
                )
                .await?;
                return Ok(false);
            } else {
                session_state
                    .current_group_next_article(current_article, None)
                    .unwrap_or(current_article + 1)
            };
            session_state.current_article = Some(next_article);
            let response = if let Some(index) = config.article_index() {
                build_navigation_article_response_into(response_buffer, index, next_article)?
            } else {
                next_response_for_article(next_article)
            };
            write_response(writer, pending_write, response, session_stats).await?;
            Ok(false)
        }
        RequestKind::NewGroups => {
            let args = command_args(command, command_lines).unwrap_or_default();
            if let Some(index) = config.article_index() {
                let response = newgroups_response_for_index_into(aux_response_buffer, args, index);
                write_response(writer, pending_write, response, session_stats).await?;
            } else if newgroups_datetime_key(args)
                .is_some_and(|datetime| datetime >= FAR_FUTURE_DATETIME_KEY)
            {
                write_response(
                    writer,
                    pending_write,
                    NEWGROUPS_EMPTY_RESPONSE,
                    session_stats,
                )
                .await?;
            } else {
                write_response(writer, pending_write, NEWGROUPS_RESPONSE, session_stats).await?;
            }
            Ok(false)
        }
        RequestKind::NewNews => {
            let args = command_args(command, command_lines).unwrap_or_default();
            if let Some(index) = config.article_index() {
                let response = newnews_response_for_index_into(aux_response_buffer, args, index);
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(writer, pending_write, newnews_response(args), session_stats)
                    .await?;
            }
            Ok(false)
        }
        RequestKind::Post => {
            write_response(
                writer,
                pending_write,
                b"440 posting not permitted\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::Ihave => {
            write_response(
                writer,
                pending_write,
                b"435 article not wanted\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::Check => {
            write_response(
                writer,
                pending_write,
                b"502 command unavailable\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::TakeThis => {
            write_response(
                writer,
                pending_write,
                b"502 command unavailable\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::AuthInfoUser => {
            write_response(
                writer,
                pending_write,
                b"483 command unavailable until TLS has been negotiated\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::AuthInfoPass => {
            write_response(
                writer,
                pending_write,
                b"483 command unavailable until TLS has been negotiated\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::AuthInfo => {
            write_response(
                writer,
                pending_write,
                b"502 command unavailable\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::StartTls => {
            write_response(
                writer,
                pending_write,
                b"502 command unavailable\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::Over => {
            if let Some(response) = overview_selector_error(
                command,
                command_lines,
                session_state,
                config.article_index(),
            ) {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if let Some(index) = config.article_index()
                && let Some(response) = over_response_for_args_with_index(
                    aux_response_buffer,
                    command,
                    command_lines,
                    session_state,
                    index,
                )
            {
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    over_response(command, command_lines, session_state),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::Xover => {
            if let Some(response) = overview_selector_error(
                command,
                command_lines,
                session_state,
                config.article_index(),
            ) {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if let Some(index) = config.article_index()
                && let Some(response) = xover_response_for_args_with_index(
                    aux_response_buffer,
                    command,
                    command_lines,
                    session_state,
                    index,
                )
            {
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    xover_response(command, command_lines, session_state),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::Hdr => {
            if let Some(response) = overview_selector_error(
                command,
                command_lines,
                session_state,
                config.article_index(),
            ) {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if let Some(index) = config.article_index()
                && let Some(response) = hdr_response_for_args_with_index(
                    aux_response_buffer,
                    command,
                    command_lines,
                    session_state,
                    index,
                )
            {
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    hdr_response(command, command_lines, session_state),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::Xhdr => {
            if let Some(response) = overview_selector_error(
                command,
                command_lines,
                session_state,
                config.article_index(),
            ) {
                write_response(writer, pending_write, response, session_stats).await?;
                return Ok(false);
            }
            if let Some(index) = config.article_index()
                && let Some(response) = xhdr_response_for_args_with_index(
                    aux_response_buffer,
                    command,
                    command_lines,
                    session_state,
                    index,
                )
            {
                write_response(writer, pending_write, response, session_stats).await?;
            } else {
                write_response(
                    writer,
                    pending_write,
                    xhdr_response(command, command_lines, session_state),
                    session_stats,
                )
                .await?;
            }
            Ok(false)
        }
        RequestKind::Capabilities => {
            write_response(writer, pending_write, CAPABILITIES_RESPONSE, session_stats).await?;
            Ok(false)
        }
        RequestKind::Help => {
            write_response(writer, pending_write, HELP_RESPONSE, session_stats).await?;
            Ok(false)
        }
        RequestKind::Date => {
            let response = current_date_response();
            write_response(writer, pending_write, &response, session_stats).await?;
            Ok(false)
        }
        RequestKind::ModeReader => {
            write_response(writer, pending_write, MODE_READER_RESPONSE, session_stats).await?;
            Ok(false)
        }
        RequestKind::ModeStream => {
            write_response(
                writer,
                pending_write,
                b"502 command unavailable\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
        RequestKind::Quit => {
            write_response(writer, pending_write, QUIT_RESPONSE, session_stats).await?;
            Ok(true)
        }
        RequestKind::Unknown if command.syntax_error => {
            let response = if command.line_too_long {
                b"501 command line too long\r\n".as_slice()
            } else if command.authinfo_sasl_base64_error {
                b"504 base64 encoding error\r\n".as_slice()
            } else {
                b"501 command syntax error\r\n".as_slice()
            };
            write_response(writer, pending_write, response, session_stats).await?;
            Ok(false)
        }
        _ => {
            write_response(
                writer,
                pending_write,
                b"500 unknown command\r\n",
                session_stats,
            )
            .await?;
            Ok(false)
        }
    }
}

#[derive(Debug, Clone)]
struct PendingWritePool {
    inner: Arc<Mutex<Vec<Vec<u8>>>>,
    capacity: usize,
    max_buffers: usize,
}

#[derive(Debug, Clone)]
struct GeneratedResponseBufferPool {
    inner: Arc<Mutex<Vec<Vec<u8>>>>,
    capacity: usize,
    max_buffers: usize,
}

struct PendingWrite {
    buf: Vec<u8>,
    pool: Option<PendingWritePool>,
}

struct GeneratedResponseBuffer {
    buf: Vec<u8>,
    pool: Option<GeneratedResponseBufferPool>,
}

struct GeneratedResponse<'a> {
    prefix: &'a [u8],
    target_bytes: usize,
}

impl<'a> GeneratedResponse<'a> {
    const fn new(prefix: &'a [u8], target_bytes: usize) -> Self {
        Self {
            prefix,
            target_bytes,
        }
    }
}

fn build_generated_response(prefix: &[u8], target_bytes: usize) -> Box<[u8]> {
    let response = GeneratedResponse::new(prefix, target_bytes);
    let mut buffer = Vec::with_capacity(response.total_len());
    buffer.extend_from_slice(response.prefix);

    if response.prefix.len() < response.target_bytes {
        append_repeated_payload_at_least(
            &mut buffer,
            BODY_LINE,
            response.target_bytes - response.prefix.len(),
        );
    }

    append_dot_terminator(&mut buffer);
    buffer.into_boxed_slice()
}

fn build_server_payload(mode: PayloadMode, size: usize) -> Box<[u8]> {
    match mode {
        PayloadMode::Plain => build_repeated_payload(size),
        PayloadMode::Yenc => payload::encode_yenc_payload(size),
    }
}

fn frame_prebuilt_payload(prefix: &[u8], payload: &[u8]) -> Box<[u8]> {
    let mut response = Vec::with_capacity(prefix.len() + payload.len() + DOT_TERMINATOR.len());
    response.extend_from_slice(prefix);
    response.extend_from_slice(payload);
    append_dot_terminator(&mut response);
    response.into_boxed_slice()
}

fn prepared_payload_slice(
    mode: PayloadMode,
    payload: &[u8],
    target_bytes: usize,
    header_len: usize,
) -> &[u8] {
    match mode {
        PayloadMode::Yenc => payload,
        PayloadMode::Plain => {
            &payload[..repeated_payload_len_at_least(target_bytes.saturating_sub(header_len))]
        }
    }
}

fn build_repeated_payload(target_bytes: usize) -> Box<[u8]> {
    let mut buffer = Vec::with_capacity(target_bytes.saturating_add(BODY_LINE.len()));
    append_repeated_payload_at_least(&mut buffer, BODY_LINE, target_bytes);
    buffer.into_boxed_slice()
}

fn generated_response_buffer_capacity(article_bytes: usize, body_bytes: usize) -> usize {
    article_bytes
        .max(body_bytes)
        .max(512)
        .saturating_add(GENERATED_RESPONSE_EXTRA_CAPACITY)
}

fn ensure_vec_capacity(buffer: &mut Vec<u8>, total_capacity: usize) {
    let additional = total_capacity.saturating_sub(buffer.capacity());
    if additional != 0 {
        buffer.reserve(additional);
    }
}

fn append_synthetic_article_headers(buffer: &mut Vec<u8>, message_id: &str) {
    append_synthetic_article_headers_bytes(buffer, message_id.as_bytes());
}

fn append_synthetic_article_headers_bytes(buffer: &mut Vec<u8>, message_id: &[u8]) {
    buffer.extend_from_slice(
        b"Path: nntpbench.local!mock\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.binaries.bench\r\nSubject: nntpbench synthetic article\r\nMessage-ID: ",
    );
    buffer.extend_from_slice(message_id);
    buffer.extend_from_slice(b"\r\nDate: Fri, 15 May 2026 00:00:00 +0000\r\n");
}

fn build_article_response_header_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
) -> &'a [u8] {
    buffer.clear();
    ensure_vec_capacity(
        buffer,
        ARTICLE_RESPONSE_PREFIX
            .len()
            .saturating_add(message_id.len())
            .saturating_add(ARTICLE_RESPONSE_HEADER_EXTRA_CAPACITY),
    );
    append_article_response_header(buffer, article_id, message_id);
    buffer.as_slice()
}

fn append_article_response_header(buffer: &mut Vec<u8>, article_id: u64, message_id: &str) {
    write!(buffer, "220 {article_id} {message_id} article follows\r\n")
        .expect("write to Vec cannot fail");
    append_synthetic_article_headers(buffer, message_id);
    buffer.extend_from_slice(CRLF);
}

fn append_message_id_article_response_header(buffer: &mut Vec<u8>, message_id: &[u8]) {
    buffer.extend_from_slice(b"220 0 ");
    buffer.extend_from_slice(message_id);
    buffer.extend_from_slice(b" article follows\r\n");
    append_synthetic_article_headers_bytes(buffer, message_id);
    buffer.extend_from_slice(CRLF);
}

fn build_selected_article_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    config: &ServerConfig,
) -> &'a [u8] {
    let mut message_id = arrayvec::ArrayString::<64>::new();
    write!(&mut message_id, "<article.{article_id}@nntpbench.local>")
        .expect("write to ArrayString cannot fail");
    build_article_response_into(buffer, article_id, &message_id, config)
}

fn build_message_id_article_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    message_id: &MessageId<'_>,
    config: &ServerConfig,
) -> &'a [u8] {
    build_article_response_into(buffer, 0, message_id.as_str(), config)
}

fn build_article_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
    config: &ServerConfig,
) -> &'a [u8] {
    buffer.clear();
    ensure_vec_capacity(
        buffer,
        config
            .article_response
            .len()
            .max(ARTICLE_RESPONSE_PREFIX.len())
            .saturating_add(GENERATED_RESPONSE_EXTRA_CAPACITY),
    );
    build_article_response_header_into(buffer, article_id, message_id);

    buffer.extend_from_slice(config.article_payload_for_header(buffer.len()));

    append_dot_terminator(buffer);
    buffer.as_slice()
}

fn build_selected_body_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    config: &ServerConfig,
) -> &'a [u8] {
    let mut message_id = arrayvec::ArrayString::<64>::new();
    write!(&mut message_id, "<article.{article_id}@nntpbench.local>")
        .expect("write to ArrayString cannot fail");
    build_body_response_into(buffer, article_id, &message_id, config)
}

fn build_message_id_body_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    message_id: &MessageId<'_>,
    config: &ServerConfig,
) -> &'a [u8] {
    build_body_response_into(buffer, 0, message_id.as_str(), config)
}

fn build_body_response_header_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
) -> &'a [u8] {
    buffer.clear();
    write!(buffer, "222 {article_id} {message_id} body follows\r\n")
        .expect("write to Vec cannot fail");
    buffer.as_slice()
}

fn build_body_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
    config: &ServerConfig,
) -> &'a [u8] {
    buffer.clear();
    ensure_vec_capacity(
        buffer,
        config
            .body_response
            .len()
            .max(BODY_RESPONSE_PREFIX.len())
            .saturating_add(GENERATED_RESPONSE_EXTRA_CAPACITY),
    );
    write!(buffer, "222 {article_id} {message_id} body follows\r\n")
        .expect("write to Vec cannot fail");

    buffer.extend_from_slice(config.body_payload_for_header(buffer.len()));

    append_dot_terminator(buffer);
    buffer.as_slice()
}

fn build_selected_head_response_into(buffer: &mut Vec<u8>, article_id: u64) -> &[u8] {
    let mut message_id = arrayvec::ArrayString::<64>::new();
    write!(&mut message_id, "<article.{article_id}@nntpbench.local>")
        .expect("write to ArrayString cannot fail");
    build_head_response_into(buffer, article_id, &message_id)
}

fn build_message_id_head_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    message_id: &MessageId<'_>,
) -> &'a [u8] {
    build_head_response_into(buffer, 0, message_id.as_str())
}

fn build_head_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
) -> &'a [u8] {
    buffer.clear();
    write!(
        buffer,
        "221 {article_id} {message_id} article retrieved\r\n"
    )
    .expect("write to Vec cannot fail");
    append_synthetic_article_headers(buffer, message_id);
    append_dot_terminator(buffer);
    buffer.as_slice()
}

fn build_selected_stat_response_into(buffer: &mut Vec<u8>, article_id: u64) -> &[u8] {
    let mut message_id = arrayvec::ArrayString::<64>::new();
    write!(&mut message_id, "<article.{article_id}@nntpbench.local>")
        .expect("write to ArrayString cannot fail");
    build_stat_response_into(buffer, article_id, &message_id)
}

fn build_message_id_stat_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    message_id: &MessageId<'_>,
) -> &'a [u8] {
    build_stat_response_into(buffer, 0, message_id.as_str())
}

fn build_stat_response_into<'a>(
    buffer: &'a mut Vec<u8>,
    article_id: u64,
    message_id: &str,
) -> &'a [u8] {
    buffer.clear();
    buffer.reserve(64 + message_id.len());
    write!(
        buffer,
        "223 {article_id} {message_id} article retrieved\r\n"
    )
    .expect("write to Vec cannot fail");
    buffer.as_slice()
}

fn append_repeated_payload_at_least(buffer: &mut Vec<u8>, line: &[u8], min_bytes: usize) {
    if line.is_empty() {
        return;
    }

    let copies = min_bytes.div_ceil(line.len());
    buffer.reserve(copies * line.len());
    for _ in 0..copies {
        buffer.extend_from_slice(line);
    }
}

fn repeated_payload_len_at_least(min_bytes: usize) -> usize {
    min_bytes.div_ceil(BODY_LINE.len()) * BODY_LINE.len()
}

impl GeneratedResponse<'_> {
    fn total_len(&self) -> usize {
        let payload_bytes = if self.prefix.len() < self.target_bytes {
            let missing = self.target_bytes - self.prefix.len();
            missing.div_ceil(BODY_LINE.len()) * BODY_LINE.len()
        } else {
            0
        };
        self.prefix.len() + payload_bytes + DOT_TERMINATOR.len()
    }
}

impl PendingWritePool {
    fn new(capacity: usize, max_buffers: usize) -> Self {
        let max_buffers = max_buffers.max(1);
        Self {
            inner: Arc::new(Mutex::new(Vec::with_capacity(max_buffers))),
            capacity: capacity.max(1),
            max_buffers,
        }
    }

    fn acquire(&self) -> PendingWrite {
        let buf = self
            .inner
            .lock()
            .ok()
            .and_then(|mut buffers| buffers.pop())
            .unwrap_or_else(|| Vec::with_capacity(self.capacity));

        debug_assert_eq!(buf.len(), 0);
        PendingWrite {
            buf,
            pool: Some(self.clone()),
        }
    }

    fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() != self.capacity {
            return;
        }
        buf.clear();
        if let Ok(mut buffers) = self.inner.lock()
            && buffers.len() < self.max_buffers
        {
            buffers.push(buf);
        }
    }

    #[cfg(test)]
    fn available_for_test(&self) -> usize {
        self.inner.lock().map_or(0, |buffers| buffers.len())
    }
}

impl GeneratedResponseBufferPool {
    fn new(capacity: usize, max_buffers: usize) -> Self {
        let max_buffers = max_buffers.max(1);
        Self {
            inner: Arc::new(Mutex::new(Vec::with_capacity(max_buffers))),
            capacity: capacity.max(1),
            max_buffers,
        }
    }

    fn acquire(&self) -> GeneratedResponseBuffer {
        let buf = self
            .inner
            .lock()
            .ok()
            .and_then(|mut buffers| buffers.pop())
            .unwrap_or_else(|| Vec::with_capacity(self.capacity));

        debug_assert_eq!(buf.len(), 0);
        GeneratedResponseBuffer {
            buf,
            pool: Some(self.clone()),
        }
    }

    fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() != self.capacity {
            return;
        }
        buf.clear();
        if let Ok(mut buffers) = self.inner.lock()
            && buffers.len() < self.max_buffers
        {
            buffers.push(buf);
        }
    }

    #[cfg(test)]
    fn available_for_test(&self) -> usize {
        self.inner.lock().map_or(0, |buffers| buffers.len())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
impl PendingWrite {
    #[cfg(test)]
    fn new(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity.max(1)),
            pool: None,
        }
    }

    fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    async fn push<W>(&mut self, writer: &mut W, response: &[u8]) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if response.len() > self.capacity() {
            self.write_with_response(writer, response).await?;
            return Ok(());
        }

        if self.buf.len() + response.len() > self.capacity() {
            self.flush(writer).await?;
        }

        self.buf.extend_from_slice(response);
        Ok(())
    }

    async fn write_with_response<W>(&mut self, writer: &mut W, response: &[u8]) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.buf.is_empty() {
            writer.write_all(response).await?;
            return Ok(());
        }

        let mut slices = [IoSlice::new(&self.buf), IoSlice::new(response)];
        write_all_vectored(writer, &mut slices).await?;
        self.buf.clear();
        Ok(())
    }

    async fn flush<W>(&mut self, writer: &mut W) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        if self.buf.is_empty() {
            return Ok(());
        }

        writer.write_all(&self.buf).await?;
        self.buf.clear();
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buf.len()
    }

    #[cfg(test)]
    fn capacity_for_test(&self) -> usize {
        self.capacity()
    }

    #[cfg(test)]
    fn buffer_ptr_for_test(&self) -> *const u8 {
        self.buf.as_ptr()
    }
}

impl Drop for PendingWrite {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.release(std::mem::take(&mut self.buf));
        }
    }
}

impl Deref for GeneratedResponseBuffer {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for GeneratedResponseBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl GeneratedResponseBuffer {
    #[cfg(test)]
    fn capacity_for_test(&self) -> usize {
        self.buf.capacity()
    }

    #[cfg(test)]
    fn buffer_ptr_for_test(&self) -> *const u8 {
        self.buf.as_ptr()
    }
}

impl Drop for GeneratedResponseBuffer {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.release(std::mem::take(&mut self.buf));
        }
    }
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

pub fn process_request_to_buffer<W>(
    request: RequestLine<'_>,
    config: &ServerConfig,
    stats: &Stats,
    response_buffer: &mut Vec<u8>,
    output: &mut W,
) -> bool
where
    W: Write,
{
    stats.commands.fetch_add(1, Ordering::Relaxed);

    if matches!(request.kind(), RequestKind::Date) {
        let response = current_date_response();
        stats
            .bytes_sent
            .fetch_add(response.len() as u64, Ordering::Relaxed);
        output.write_all(&response).expect("response write failed");
        return false;
    }

    let response = match request.kind() {
        RequestKind::Article => {
            stats.article_requests.fetch_add(1, Ordering::Relaxed);
            if config.article_dir.is_some() {
                if write_stored_article_response_to(
                    output,
                    config,
                    RequestKind::Article,
                    parse_article_id_arg(request.args()),
                    request.message_id().as_ref(),
                    stats,
                )
                .expect("response write failed")
                {
                    return false;
                }
                stats.bytes_sent.fetch_add(
                    article_not_found_response(
                        parse_article_id_arg(request.args()),
                        request.message_id().as_ref(),
                    )
                    .len() as u64,
                    Ordering::Relaxed,
                );
                output
                    .write_all(article_not_found_response(
                        parse_article_id_arg(request.args()),
                        request.message_id().as_ref(),
                    ))
                    .expect("response write failed");
                return false;
            }
            if let Some(message_id) = request.message_id() {
                let response =
                    build_message_id_article_response_into(response_buffer, &message_id, config);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            if let Some(article_id) = parse_article_id_arg(request.args()).filter(|id| *id != 1) {
                let response =
                    build_selected_article_response_into(response_buffer, article_id, config);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            stats
                .bytes_sent
                .fetch_add(config.article_response().len() as u64, Ordering::Relaxed);
            output
                .write_all(config.article_response())
                .expect("response write failed");
            return false;
        }
        RequestKind::Head => {
            stats.article_requests.fetch_add(1, Ordering::Relaxed);
            if let Some(message_id) = request.message_id() {
                let response = build_message_id_head_response_into(response_buffer, &message_id);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            let article_id = parse_article_id_arg(request.args()).unwrap_or(1);
            if config.article_dir.is_some()
                && write_stored_article_response_to(
                    output,
                    config,
                    RequestKind::Head,
                    Some(article_id),
                    None,
                    stats,
                )
                .expect("response write failed")
            {
                return false;
            }
            if article_id != 1 {
                let response = build_selected_head_response_into(response_buffer, article_id);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            stats
                .bytes_sent
                .fetch_add(config.head_response().len() as u64, Ordering::Relaxed);
            output
                .write_all(config.head_response())
                .expect("response write failed");
            return false;
        }
        RequestKind::Stat => {
            stats.article_requests.fetch_add(1, Ordering::Relaxed);
            if let Some(message_id) = request.message_id() {
                let response = build_message_id_stat_response_into(response_buffer, &message_id);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            let article_id = parse_article_id_arg(request.args()).unwrap_or(1);
            if config.article_dir.is_some()
                && write_stored_article_response_to(
                    output,
                    config,
                    RequestKind::Stat,
                    Some(article_id),
                    None,
                    stats,
                )
                .expect("response write failed")
            {
                return false;
            }
            if article_id != 1 {
                let response = build_selected_stat_response_into(response_buffer, article_id);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            stats
                .bytes_sent
                .fetch_add(config.stat_response().len() as u64, Ordering::Relaxed);
            output
                .write_all(config.stat_response())
                .expect("response write failed");
            return false;
        }
        RequestKind::Body => {
            stats.body_requests.fetch_add(1, Ordering::Relaxed);
            if let Some(message_id) = request.message_id() {
                let response =
                    build_message_id_body_response_into(response_buffer, &message_id, config);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            let article_id = parse_article_id_arg(request.args()).unwrap_or(1);
            if config.article_dir.is_some()
                && write_stored_article_response_to(
                    output,
                    config,
                    RequestKind::Body,
                    Some(article_id),
                    None,
                    stats,
                )
                .expect("response write failed")
            {
                return false;
            }
            if article_id != 1 {
                let response =
                    build_selected_body_response_into(response_buffer, article_id, config);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            }
            stats
                .bytes_sent
                .fetch_add(config.body_response().len() as u64, Ordering::Relaxed);
            output
                .write_all(config.body_response())
                .expect("response write failed");
            return false;
        }
        RequestKind::List => LIST_RESPONSE,
        RequestKind::ListActive => {
            let args = list_variant_wildmat_args(request.kind(), request.args());
            if let Some(index) = config.article_index() {
                let response = list_active_response_for_index_into(response_buffer, args, index);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            } else {
                list_active_response(args)
            }
        }
        RequestKind::ListActiveTimes => {
            let args = list_variant_wildmat_args(request.kind(), request.args());
            if let Some(index) = config.article_index() {
                let response =
                    list_active_times_response_for_index_into(response_buffer, args, index);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            } else {
                list_active_times_response(args)
            }
        }
        RequestKind::ListNewsgroups => {
            let args = list_variant_wildmat_args(request.kind(), request.args());
            if let Some(index) = config.article_index() {
                let response =
                    list_newsgroups_response_for_index_into(response_buffer, args, index);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            } else {
                list_newsgroups_response(args)
            }
        }
        RequestKind::ListOverviewFmt => LIST_OVERVIEW_FMT_RESPONSE,
        RequestKind::ListHeaders => LIST_HEADERS_RESPONSE,
        RequestKind::ListDistribPats => LIST_DISTRIB_PATS_RESPONSE,
        RequestKind::Group => group_response_for_args(request.args()),
        RequestKind::ListGroup => listgroup_response_for_args(request.args(), None),
        RequestKind::Last => LAST_RESPONSE,
        RequestKind::Next => NEXT_RESPONSE,
        RequestKind::NewGroups => {
            if let Some(index) = config.article_index() {
                let response =
                    newgroups_response_for_index_into(response_buffer, request.args(), index);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            } else {
                NEWGROUPS_RESPONSE
            }
        }
        RequestKind::NewNews => {
            if let Some(index) = config.article_index() {
                let response =
                    newnews_response_for_index_into(response_buffer, request.args(), index);
                stats
                    .bytes_sent
                    .fetch_add(response.len() as u64, Ordering::Relaxed);
                output.write_all(response).expect("response write failed");
                return false;
            } else {
                newnews_response(request.args())
            }
        }
        RequestKind::Post => b"440 posting not permitted\r\n",
        RequestKind::Ihave => b"435 article not wanted\r\n",
        RequestKind::Check | RequestKind::TakeThis | RequestKind::StartTls => {
            b"502 command unavailable\r\n"
        }
        RequestKind::AuthInfoUser | RequestKind::AuthInfoPass => {
            b"483 command unavailable until TLS has been negotiated\r\n"
        }
        RequestKind::AuthInfo => b"502 command unavailable\r\n",
        RequestKind::Over => over_response_for_args(request.args()),
        RequestKind::Xover => xover_response_for_args(request.args()),
        RequestKind::Hdr => hdr_response_for_args(request.args()),
        RequestKind::Xhdr => xhdr_response_for_args(request.args()),
        RequestKind::Capabilities => CAPABILITIES_RESPONSE,
        RequestKind::Help => HELP_RESPONSE,
        RequestKind::ModeReader => MODE_READER_RESPONSE,
        RequestKind::ModeStream => b"502 command unavailable\r\n",
        RequestKind::Quit => QUIT_RESPONSE,
        RequestKind::Unknown if is_known_request_syntax_error(request) => {
            if authinfo_sasl_initial_response_base64_error(request.verb(), request.args()) {
                b"504 base64 encoding error\r\n".as_slice()
            } else {
                b"501 command syntax error\r\n".as_slice()
            }
        }
        _ => b"500 unknown command\r\n",
    };

    stats
        .bytes_sent
        .fetch_add(response.len() as u64, Ordering::Relaxed);
    output.write_all(response).expect("response write failed");
    matches!(request.kind(), RequestKind::Quit)
}

pub fn for_each_request_line_in_batch<F>(
    input: &[u8],
    max_pipeline_depth: usize,
    mut visit: F,
) -> usize
where
    F: FnMut(RequestLine<'_>),
{
    let mut start = 0;
    let mut count = 0;

    while count < max_pipeline_depth {
        let end = match detect_response_line_end_from(input, start) {
            ResponseLineStatus::CompleteAt(end) => end,
            ResponseLineStatus::NeedMore | ResponseLineStatus::Invalid => break,
        };
        let request = RequestLine::parse(&input[start..end]);
        let line = &input[start..end];
        let takethis = matches!(request.kind(), RequestKind::TakeThis)
            || is_known_transfer_command(line, b"TAKETHIS");
        let posted_body = (matches!(request.kind(), RequestKind::Post | RequestKind::Ihave)
            || is_known_transfer_command(line, b"POST")
            || is_known_transfer_command(line, b"IHAVE"))
            && next_batch_line_contains_colon(input, end);
        if takethis || posted_body {
            let TransferBodyScan::Complete(body_end) = scan_dot_terminated_body(input, end) else {
                break;
            };
            visit(request);
            count += 1;
            start = body_end;
            continue;
        }
        visit(request);
        count += 1;
        start = end;
    }

    start
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn write_response<W>(
    writer: &mut W,
    pending_write: &mut PendingWrite,
    response: &[u8],
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    session_stats.bytes_sent += response.len() as u64;

    if response.len() <= 4096 {
        pending_write.push(writer, response).await?;
        return Ok(());
    }

    pending_write.write_with_response(writer, response).await
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct StaticPayloadMemfd {
    file: fs::File,
    body_response_offset: u64,
    body_response_len: usize,
    article_response_offset: u64,
    article_response_len: usize,
    body_payload_offset: u64,
    body_payload_len: usize,
    article_payload_offset: u64,
    article_payload_len: usize,
}

#[cfg(target_os = "linux")]
impl StaticPayloadMemfd {
    fn build(
        body_response: &[u8],
        article_response: &[u8],
        body_payload: &[u8],
        article_payload: &[u8],
    ) -> Option<Self> {
        use std::os::fd::FromRawFd;

        if body_response.len() <= 4096 && article_response.len() <= 4096 {
            return None;
        }
        // SAFETY: `c"nntpbench-payloads"` is a valid NUL-terminated string and
        // `MFD_CLOEXEC` is a valid `memfd_create` flag on Linux.
        let fd = unsafe { libc::memfd_create(c"nntpbench-payloads".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a freshly created, valid, exclusively owned file descriptor.
        let mut file = unsafe { fs::File::from_raw_fd(fd) };

        let mut offset = 0_u64;
        let body_response_offset = offset;
        file.write_all(body_response).ok()?;
        offset += body_response.len() as u64;

        let article_response_offset = offset;
        file.write_all(article_response).ok()?;
        offset += article_response.len() as u64;

        let body_payload_offset = offset;
        file.write_all(body_payload).ok()?;
        file.write_all(DOT_TERMINATOR).ok()?;
        offset += (body_payload.len() + DOT_TERMINATOR.len()) as u64;

        let article_payload_offset = offset;
        file.write_all(article_payload).ok()?;
        file.write_all(DOT_TERMINATOR).ok()?;

        Some(Self {
            file,
            body_response_offset,
            body_response_len: body_response.len(),
            article_response_offset,
            article_response_len: article_response.len(),
            body_payload_offset,
            body_payload_len: body_payload.len(),
            article_payload_offset,
            article_payload_len: article_payload.len(),
        })
    }
}

#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
async fn sendfile_all(
    stream: &TcpStream,
    file: &fs::File,
    mut offset: u64,
    mut remaining: usize,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let out_fd = stream.as_raw_fd();
    let in_fd = file.as_raw_fd();
    while remaining > 0 {
        let written = stream
            .async_io(tokio::io::Interest::WRITABLE, || {
                loop {
                    let mut off = libc::off_t::try_from(offset).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "sendfile offset overflow")
                    })?;
                    // SAFETY: `out_fd` is a valid non-blocking TCP socket owned by `stream`,
                    // and `in_fd` is a valid Linux memfd owned by `file`.
                    let rc = unsafe { libc::sendfile(out_fd, in_fd, &mut off, remaining) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    return Ok(rc as usize);
                }
            })
            .await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sendfile wrote zero bytes",
            ));
        }
        offset += written as u64;
        remaining -= written;
    }
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn write_static_response<W, C>(
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    response: &[u8],
    #[cfg(target_os = "linux")] memfd_slice: Option<(&fs::File, u64, usize)>,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    #[cfg(target_os = "linux")]
    if response.len() > 4096
        && let Some((file, offset, len)) = memfd_slice
        && cork_control.sendfile_stream(writer).is_some()
    {
        session_stats.bytes_sent += len as u64;
        pending_write.flush(writer).await?;
        let tcp = cork_control
            .sendfile_stream(writer)
            .expect("verified above");
        return sendfile_all(tcp, file, offset, len).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cork_control;

    write_response(writer, pending_write, response, session_stats).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[allow(clippy::too_many_arguments)]
async fn write_body_response_vectored<W, C>(
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    response_buffer: &mut Vec<u8>,
    article_id: u64,
    message_id: &str,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    let header = build_body_response_header_into(response_buffer, article_id, message_id);
    let payload = config.body_payload_for_header(header.len());
    let total_len = header.len() + payload.len() + DOT_TERMINATOR.len();
    session_stats.bytes_sent += total_len as u64;

    if total_len <= 4096 {
        pending_write.push(writer, header).await?;
        pending_write.push(writer, payload).await?;
        pending_write.push(writer, DOT_TERMINATOR).await?;
        return Ok(());
    }

    pending_write.flush(writer).await?;

    #[cfg(target_os = "linux")]
    if payload.len() > 4096
        && let Some(memfd) = config.payload_memfd.as_ref()
        && cork_control.sendfile_stream(writer).is_some()
    {
        writer.write_all(header).await?;
        let send_len = if payload.len() == memfd.body_payload_len {
            payload.len() + DOT_TERMINATOR.len()
        } else {
            payload.len()
        };
        let tcp = cork_control
            .sendfile_stream(writer)
            .expect("verified above");
        sendfile_all(tcp, &memfd.file, memfd.body_payload_offset, send_len).await?;
        if payload.len() != memfd.body_payload_len {
            writer.write_all(DOT_TERMINATOR).await?;
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cork_control;

    let mut slices = [
        IoSlice::new(header),
        IoSlice::new(payload),
        IoSlice::new(DOT_TERMINATOR),
    ];
    write_all_vectored(writer, &mut slices).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[allow(clippy::too_many_arguments)]
async fn write_message_id_article_response<W, C>(
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    response_buffer: &mut Vec<u8>,
    message_id: &MessageId<'_>,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    let header = build_article_response_header_into(response_buffer, 0, message_id.as_str());
    let payload = config.article_payload_for_header(header.len());
    session_stats.bytes_sent +=
        header.len() as u64 + payload.len() as u64 + DOT_TERMINATOR.len() as u64;

    pending_write.flush(writer).await?;

    #[cfg(target_os = "linux")]
    if payload.len() > 4096
        && let Some(memfd) = config.payload_memfd.as_ref()
        && cork_control.sendfile_stream(writer).is_some()
    {
        writer.write_all(header).await?;
        let send_len = if payload.len() == memfd.article_payload_len {
            payload.len() + DOT_TERMINATOR.len()
        } else {
            payload.len()
        };
        let tcp = cork_control
            .sendfile_stream(writer)
            .expect("verified above");
        sendfile_all(tcp, &memfd.file, memfd.article_payload_offset, send_len).await?;
        if payload.len() != memfd.article_payload_len {
            writer.write_all(DOT_TERMINATOR).await?;
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cork_control;

    let mut slices = [
        IoSlice::new(header),
        IoSlice::new(payload),
        IoSlice::new(DOT_TERMINATOR),
    ];
    write_all_vectored(writer, &mut slices).await
}

#[allow(clippy::too_many_arguments)]
async fn write_batched_message_id_article_responses<W, C>(
    commands: &[ParsedCommand],
    command_lines: &CommandLineBatch,
    config: &ServerConfig,
    session_stats: &mut SessionStats,
    writer: &mut W,
    cork_control: &C,
    pending_write: &mut PendingWrite,
    response_buffer: &mut Vec<u8>,
) -> io::Result<usize>
where
    W: AsyncWrite + Unpin,
    C: CorkControl<W>,
{
    if commands.len() < 2 || config.article_dir.is_some() || config.miss_rate > 0.0 {
        return Ok(0);
    }

    response_buffer.clear();
    let mut ranges = ArrayVec::<(usize, usize, usize), MAX_BATCHED_ARTICLE_RESPONSES>::new();
    let mut batch_bytes = 0_usize;
    for command in commands.iter().take(MAX_BATCHED_ARTICLE_RESPONSES) {
        if !matches!(command.kind, RequestKind::Article) {
            break;
        }
        let Some(message_id) = command_message_id_bytes(command, command_lines) else {
            break;
        };
        let header_start = response_buffer.len();
        append_message_id_article_response_header(response_buffer, message_id);
        let header_end = response_buffer.len();
        let payload_len = config
            .article_payload_for_header(header_end - header_start)
            .len();
        let response_len = (header_end - header_start) + payload_len + DOT_TERMINATOR.len();
        if !ranges.is_empty()
            && batch_bytes.saturating_add(response_len) > MAX_BATCHED_ARTICLE_RESPONSE_BYTES
        {
            response_buffer.truncate(header_start);
            break;
        }
        batch_bytes += response_len;
        ranges.push((header_start, header_end, payload_len));
    }

    if ranges.len() < 2 {
        return Ok(0);
    }

    let count = ranges.len();
    session_stats.commands += count as u64;
    session_stats.article_requests += count as u64;
    session_stats.bytes_sent += ranges
        .iter()
        .map(|(start, end, payload_len)| {
            (end - start) as u64 + *payload_len as u64 + DOT_TERMINATOR.len() as u64
        })
        .sum::<u64>();

    pending_write.flush(writer).await?;

    #[cfg(target_os = "linux")]
    if let Some(memfd) = config.payload_memfd.as_ref()
        && config.article_payload.len() > 4096
        && cork_control.sendfile_stream(writer).is_some()
    {
        for (start, end, payload_len) in ranges {
            writer.write_all(&response_buffer[start..end]).await?;
            let send_len = if payload_len == memfd.article_payload_len {
                payload_len + DOT_TERMINATOR.len()
            } else {
                payload_len
            };
            let tcp = cork_control
                .sendfile_stream(writer)
                .expect("verified above");
            sendfile_all(tcp, &memfd.file, memfd.article_payload_offset, send_len).await?;
            if payload_len != memfd.article_payload_len {
                writer.write_all(DOT_TERMINATOR).await?;
            }
        }
        return Ok(count);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cork_control;

    let mut slices = ArrayVec::<IoSlice<'_>, MAX_BATCHED_ARTICLE_RESPONSE_SLICES>::new();
    for (start, end, payload_len) in ranges {
        slices.push(IoSlice::new(&response_buffer[start..end]));
        slices.push(IoSlice::new(&config.article_payload[..payload_len]));
        slices.push(IoSlice::new(DOT_TERMINATOR));
    }
    write_all_vectored(writer, slices.as_mut_slice()).await?;
    Ok(count)
}

fn open_stored_article_response(
    config: &ServerConfig,
    article_id: Option<u64>,
    message_id: Option<&MessageId<'_>>,
    article_path: &mut PathBuf,
) -> io::Result<Option<fs::File>> {
    let Some(root) = config.article_dir.as_ref() else {
        return Ok(None);
    };
    if let Some(article_id) = article_id
        && let Some(file) =
            open_article_response_into(root, ArticleStoreKey::Number(article_id), article_path)?
    {
        return Ok(Some(file));
    }
    if let Some(message_id) = message_id {
        return open_article_response_into(
            root,
            ArticleStoreKey::MessageId(message_id),
            article_path,
        );
    }
    Ok(None)
}

fn stored_article_message_id_exists(config: &ServerConfig, message_id: &MessageId<'_>) -> bool {
    if config.article_dir.is_none() {
        return false;
    }

    let mut article_path = PathBuf::new();
    matches!(
        open_stored_article_response(config, None, Some(message_id), &mut article_path),
        Ok(Some(_))
    )
}

impl ArticleStoreIndex {
    fn build(root: &Path) -> io::Result<Self> {
        let mut entries = Vec::new();
        collect_article_paths(root, &mut entries)?;

        let mut groups: BTreeMap<Arc<str>, ArticleStoreGroupBuilder> = BTreeMap::new();
        let mut articles_by_number = BTreeMap::new();
        let mut articles_by_message_id = HashMap::new();

        for path in entries {
            let bytes = fs::read(&path)?;
            let article = match Article::parse(&bytes) {
                Ok(article) => article,
                Err(_) => continue,
            };
            let Some(article_number) = article.article_number.map(ArticleNumber::as_u64) else {
                continue;
            };
            let message_id = Arc::<str>::from(article.message_id.as_str());
            let newsgroups = article
                .headers
                .as_ref()
                .and_then(|headers| headers.get("Newsgroups"))
                .map(parse_newsgroups)
                .unwrap_or_default();
            let date_key = article
                .headers
                .as_ref()
                .and_then(|headers| headers.get("Date"))
                .and_then(parse_rfc2822_date_key);
            let headers = article.headers.as_ref();
            let body = article.body.as_deref().unwrap_or(&[]);

            let entry = ArticleStoreEntry {
                message_id: message_id.clone(),
                newsgroups: newsgroups.clone().into_boxed_slice(),
                date_key,
                subject: headers
                    .and_then(|headers| headers.get("Subject"))
                    .unwrap_or(&[])
                    .into(),
                from: headers
                    .and_then(|headers| headers.get("From"))
                    .unwrap_or(&[])
                    .into(),
                date: headers
                    .and_then(|headers| headers.get("Date"))
                    .unwrap_or(&[])
                    .into(),
                references: headers
                    .and_then(|headers| headers.get("References"))
                    .unwrap_or(&[])
                    .into(),
                overview_bytes: headers
                    .map(|headers| article_size_for_overview(headers, body))
                    .unwrap_or(body.len() as u64),
                overview_lines: body_line_count(body),
            };
            articles_by_message_id.insert(message_id.clone(), article_number);
            articles_by_number.insert(article_number, entry);

            for group_name in newsgroups {
                let builder = groups.entry(group_name).or_default();
                builder.article_numbers.push(article_number);
                builder.active_time = builder.active_time.max(date_key.unwrap_or(0));
            }
        }

        let groups = groups
            .into_iter()
            .map(|(name, builder)| {
                let mut article_numbers = builder.article_numbers;
                article_numbers.sort_unstable();
                article_numbers.dedup();
                (
                    name,
                    ArticleStoreGroup {
                        article_numbers: article_numbers.into_boxed_slice(),
                        active_time: builder.active_time,
                    },
                )
            })
            .collect();

        Ok(Self {
            groups,
            articles_by_number,
            articles_by_message_id,
        })
    }

    fn group(&self, name: &str) -> Option<&ArticleStoreGroup> {
        self.groups.get(name)
    }

    fn article_numbers_for_group(&self, name: &str) -> Option<&[u64]> {
        self.group(name).map(|group| group.article_numbers.as_ref())
    }

    fn article_number_for_message_id(&self, message_id: &MessageId<'_>) -> Option<u64> {
        self.articles_by_message_id
            .get(message_id.as_str())
            .copied()
    }

    fn article_entry(&self, article_id: u64) -> Option<&ArticleStoreEntry> {
        self.articles_by_number.get(&article_id)
    }

    fn article_entry_for_message_id(
        &self,
        message_id: &MessageId<'_>,
    ) -> Option<&ArticleStoreEntry> {
        self.article_number_for_message_id(message_id)
            .and_then(|article_id| self.article_entry(article_id))
    }
}

#[derive(Debug, Default)]
struct ArticleStoreGroupBuilder {
    article_numbers: Vec<u64>,
    active_time: u64,
}

fn collect_article_paths(root: &Path, output: &mut Vec<PathBuf>) -> io::Result<()> {
    fn recurse(path: &Path, output: &mut Vec<PathBuf>) -> io::Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let entry_path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                if entry.file_name() == "msgid" {
                    continue;
                }
                recurse(&entry_path, output)?;
            } else if file_type.is_file()
                && entry_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.chars().all(|ch| ch.is_ascii_digit()))
            {
                output.push(entry_path);
            }
        }
        Ok(())
    }

    recurse(root, output)
}

fn parse_newsgroups(value: &[u8]) -> Vec<Arc<str>> {
    std::str::from_utf8(value)
        .ok()
        .map(|value| {
            value
                .split(',')
                .filter_map(|group| {
                    let group = group.trim();
                    (!group.is_empty()).then(|| Arc::<str>::from(group))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_rfc2822_date_key(value: &[u8]) -> Option<u64> {
    let value = std::str::from_utf8(value).ok()?.trim();
    let value = value.strip_suffix(" GMT").map_or(value, |trimmed| trimmed);
    let value = value.strip_suffix(" UTC").map_or(value, |trimmed| trimmed);
    let mut parts = value.split_whitespace();
    let first = parts.next()?;
    let day = if first.ends_with(',') {
        parts.next()?
    } else {
        first
    };
    let month = parts.next()?;
    let year = parts.next()?;
    let time = parts.next()?;
    let tz = parts.next().unwrap_or("+0000");
    if parts.next().is_some() {
        return None;
    }

    let day = day.parse::<u32>().ok()?;
    let month = match month {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = year.parse::<i32>().ok()?;
    let mut time_parts = time.split(':');
    let hour = time_parts.next()?.parse::<u32>().ok()?;
    let minute = time_parts.next()?.parse::<u32>().ok()?;
    let second = time_parts.next()?.parse::<u32>().ok()?;
    if time_parts.next().is_some() {
        return None;
    }

    let offset_seconds = if tz.eq_ignore_ascii_case("GMT") || tz == "+0000" {
        0
    } else {
        let sign = match tz.as_bytes().first().copied()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        if tz.len() != 5 || !tz[1..].bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let hours = tz[1..3].parse::<i32>().ok()?;
        let minutes = tz[3..5].parse::<i32>().ok()?;
        sign * (hours * 3600 + minutes * 60)
    };

    let days = days_from_civil(year, month, day as i32)?;
    let mut seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour * 3600 + minute * 60 + second))?;
    seconds -= i64::from(offset_seconds);
    (seconds >= 0).then_some(seconds as u64)
}

fn days_from_civil(year: i32, month: u32, day: i32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&(day as u32)) {
        return None;
    }
    let mut y = year as i64;
    let m = month as i64;
    let d = day as i64;
    y -= (m <= 2) as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn article_not_found_response(
    article_id: Option<u64>,
    message_id: Option<&MessageId<'_>>,
) -> &'static [u8] {
    if message_id.is_some() {
        b"430 no article with that message-id\r\n"
    } else if article_id.is_some() {
        b"423 no article with that number\r\n"
    } else {
        b"420 no current article selected\r\n"
    }
}

fn build_stored_article_response(kind: RequestKind, article_bytes: &[u8]) -> io::Result<Box<[u8]>> {
    if kind == RequestKind::Article {
        return Ok(article_bytes.to_vec().into_boxed_slice());
    }

    let article = Article::parse(article_bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let article_number = article.article_number.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stored article response is missing an article number",
        )
    })?;

    let mut output = Vec::with_capacity(article_bytes.len());
    match kind {
        RequestKind::Head => {
            write!(
                &mut output,
                "221 {} {} article retrieved\r\n",
                article_number.as_u64(),
                article.message_id.as_str()
            )
            .expect("write to Vec cannot fail");
            let headers = article.headers.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored article response is missing headers",
                )
            })?;
            output.extend_from_slice(headers.as_bytes());
            append_dot_terminator(&mut output);
        }
        RequestKind::Body => {
            write!(
                &mut output,
                "222 {} {} body follows\r\n",
                article_number.as_u64(),
                article.message_id.as_str()
            )
            .expect("write to Vec cannot fail");
            let body = article.body.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stored article response is missing a body",
                )
            })?;
            append_dot_stuffed_body(&mut output, body.as_ref());
            append_dot_terminator(&mut output);
        }
        RequestKind::Stat => {
            write!(
                &mut output,
                "223 {} {} article retrieved\r\n",
                article_number.as_u64(),
                article.message_id.as_str()
            )
            .expect("write to Vec cannot fail");
        }
        RequestKind::Article
        | RequestKind::List
        | RequestKind::ListActive
        | RequestKind::ListActiveTimes
        | RequestKind::ListNewsgroups
        | RequestKind::ListOverviewFmt
        | RequestKind::ListHeaders
        | RequestKind::ListDistribPats
        | RequestKind::Group
        | RequestKind::ListGroup
        | RequestKind::Last
        | RequestKind::Next
        | RequestKind::NewGroups
        | RequestKind::NewNews
        | RequestKind::Post
        | RequestKind::Ihave
        | RequestKind::Check
        | RequestKind::TakeThis
        | RequestKind::Capabilities
        | RequestKind::Help
        | RequestKind::Date
        | RequestKind::Over
        | RequestKind::Xover
        | RequestKind::Hdr
        | RequestKind::Xhdr
        | RequestKind::StartTls
        | RequestKind::AuthInfoUser
        | RequestKind::AuthInfoPass
        | RequestKind::AuthInfo
        | RequestKind::ModeReader
        | RequestKind::ModeStream
        | RequestKind::Quit
        | RequestKind::Unknown => {
            unreachable!("stored article response requested for non-article kind")
        }
    }

    Ok(output.into_boxed_slice())
}

fn append_dot_stuffed_body(output: &mut Vec<u8>, body: &[u8]) {
    let mut start = 0;
    while start < body.len() {
        let Some(line_end) = find_crlf_line_end(body, start) else {
            output.extend_from_slice(&body[start..]);
            return;
        };

        let line = &body[start..line_end - CRLF.len()];
        if line.first() == Some(&b'.') {
            output.push(b'.');
        }
        output.extend_from_slice(line);
        output.extend_from_slice(CRLF);
        start = line_end;
    }
}

struct StoredArticleResponseRequest<'message_id, 'article> {
    kind: RequestKind,
    article_id: Option<u64>,
    message_id: Option<&'message_id MessageId<'article>>,
}

async fn write_stored_article_response<W>(
    writer: &mut W,
    pending_write: &mut PendingWrite,
    config: &ServerConfig,
    request: StoredArticleResponseRequest<'_, '_>,
    session_stats: &mut SessionStats,
    article_path: &mut PathBuf,
) -> io::Result<bool>
where
    W: AsyncWrite + Unpin,
{
    let Some(file) =
        open_stored_article_response(config, request.article_id, request.message_id, article_path)?
    else {
        return Ok(false);
    };

    if request.kind != RequestKind::Article {
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)?;
        let response = build_stored_article_response(request.kind, &bytes)?;
        pending_write.flush(writer).await?;
        write_response(writer, pending_write, &response, session_stats).await?;
        return Ok(true);
    }

    pending_write.flush(writer).await?;
    write_file_response_to_async(writer, file, session_stats).await?;
    Ok(true)
}

async fn write_file_response_to_async<W>(
    writer: &mut W,
    mut file: fs::File,
    session_stats: &mut SessionStats,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(&buffer[..read]).await?;
        session_stats.bytes_sent += read as u64;
    }
}

fn write_stored_article_response_to<W>(
    output: &mut W,
    config: &ServerConfig,
    kind: RequestKind,
    article_id: Option<u64>,
    message_id: Option<&MessageId<'_>>,
    stats: &Stats,
) -> io::Result<bool>
where
    W: Write,
{
    let mut article_path = PathBuf::new();
    let Some(file) =
        open_stored_article_response(config, article_id, message_id, &mut article_path)?
    else {
        return Ok(false);
    };
    if kind != RequestKind::Article {
        let mut bytes = Vec::new();
        let mut file = file;
        file.read_to_end(&mut bytes)?;
        let response = build_stored_article_response(kind, &bytes)?;
        stats
            .bytes_sent
            .fetch_add(response.len() as u64, Ordering::Relaxed);
        output.write_all(&response)?;
        return Ok(true);
    }
    write_file_response_to(output, file, stats)?;
    Ok(true)
}

fn write_file_response_to<W>(output: &mut W, mut file: fs::File, stats: &Stats) -> io::Result<()>
where
    W: Write,
{
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        output.write_all(&buffer[..read])?;
        stats.bytes_sent.fetch_add(read as u64, Ordering::Relaxed);
    }
}

async fn flush_pending<W>(writer: &mut W, pending_write: &mut PendingWrite) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    pending_write.flush(writer).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn flush_session_writer<W>(
    writer: &mut W,
    pending_write: &mut PendingWrite,
    config: &ServerConfig,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    flush_pending(writer, pending_write).await?;
    flush_writer_if_needed(writer, config.flush).await
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn flush_writer_if_needed<W>(writer: &mut W, flush: bool) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if flush {
        #[cfg(not(coverage_nightly))]
        writer.flush().await?;
        #[cfg(coverage_nightly)]
        let _ = writer.flush().await;
    }

    Ok(())
}

#[derive(Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub body_bytes: usize,
    pub article_bytes: usize,
    pub payload_mode: PayloadMode,
    body_payload: Box<[u8]>,
    body_response: Box<[u8]>,
    article_response: Box<[u8]>,
    article_payload: Box<[u8]>,
    #[cfg(target_os = "linux")]
    payload_memfd: Option<StaticPayloadMemfd>,
    pub article_dir: Option<Arc<PathBuf>>,
    article_index: Option<Arc<ArticleStoreIndex>>,
    pub article_index_error: Option<Arc<str>>,
    pub max_connections: usize,
    pub max_pipeline_depth: usize,
    pub stats_interval: Duration,
    pub flush: bool,
    pub pending_write_bytes: usize,
    pending_write_pool: PendingWritePool,
    generated_response_buffer_pool: GeneratedResponseBufferPool,
    pub nodelay: bool,
    pub socket_recv_buffer: usize,
    pub socket_send_buffer: usize,
    pub tls_enabled: bool,
    pub latency_ms: u64,
    pub latency_jitter_ms: u64,
    pub max_mbps: Option<f64>,
    pub per_conn_mbps: Option<f64>,
    pub miss_rate: f64,
    aggregate_pacer: Option<Arc<BandwidthBucket>>,
    session_seed_counter: AtomicU64,
}

impl ServerConfig {
    pub fn from_args(args: ServerArgs) -> Self {
        Self::try_from_args(args).expect("invalid server configuration")
    }

    pub fn try_from_args(args: ServerArgs) -> io::Result<Self> {
        let listen = args.listen;
        Self::try_from_bound_args(args, listen)
    }

    #[cfg(test)]
    fn from_bound_args(args: ServerArgs, listen: SocketAddr) -> Self {
        Self::try_from_bound_args(args, listen).expect("invalid server configuration")
    }

    fn try_from_bound_args(args: ServerArgs, listen: SocketAddr) -> io::Result<Self> {
        tls::validate_server_tls_args(
            args.tls_cert.as_deref(),
            args.tls_key.as_deref(),
            args.tls_self_signed,
        )?;
        wan_sim::validate_wan_args(args.max_mbps, args.per_conn_mbps, args.miss_rate)?;

        let tls_enabled = args.tls_self_signed || args.tls_cert.is_some();
        let aggregate_pacer = args
            .max_mbps
            .map(|mbps| Arc::new(BandwidthBucket::from_mbps(mbps)));

        let body_payload = build_server_payload(args.payload_mode, args.body_bytes);
        let article_payload = build_server_payload(args.payload_mode, args.article_bytes);
        let (body_response, article_response) = match args.payload_mode {
            PayloadMode::Plain => (
                build_generated_response(BODY_RESPONSE_PREFIX, args.body_bytes),
                build_generated_response(ARTICLE_RESPONSE_PREFIX, args.article_bytes),
            ),
            PayloadMode::Yenc => (
                frame_prebuilt_payload(BODY_RESPONSE_PREFIX, &body_payload),
                frame_prebuilt_payload(ARTICLE_RESPONSE_PREFIX, &article_payload),
            ),
        };
        #[cfg(target_os = "linux")]
        let payload_memfd = StaticPayloadMemfd::build(
            &body_response,
            &article_response,
            &body_payload,
            &article_payload,
        );
        let response_capacity =
            generated_response_buffer_capacity(article_response.len(), body_response.len());
        let (article_index, article_index_error) = match args.article_dir.as_deref() {
            Some(root) => match ArticleStoreIndex::build(root) {
                Ok(index) => (Some(Arc::new(index)), None),
                Err(error) => (None, Some(Arc::<str>::from(error.to_string()))),
            },
            None => (None, None),
        };
        Ok(Self {
            listen,
            body_bytes: args.body_bytes,
            article_bytes: args.article_bytes,
            payload_mode: args.payload_mode,
            body_payload,
            body_response,
            article_response,
            article_payload,
            #[cfg(target_os = "linux")]
            payload_memfd,
            article_dir: args.article_dir.map(Arc::new),
            article_index,
            article_index_error,
            max_connections: args.max_connections,
            max_pipeline_depth: args.max_pipeline_depth.clamp(1, 1024),
            stats_interval: Duration::from_secs(args.stats_interval_secs),
            flush: args.flush,
            pending_write_bytes: args.pending_write_bytes.max(1),
            pending_write_pool: PendingWritePool::new(
                args.pending_write_bytes.max(1),
                args.max_connections
                    .max(1)
                    .clamp(1, DEFAULT_PENDING_WRITE_POOL_BUFFERS),
            ),
            generated_response_buffer_pool: GeneratedResponseBufferPool::new(
                response_capacity,
                args.max_connections
                    .max(1)
                    .clamp(1, DEFAULT_PENDING_WRITE_POOL_BUFFERS),
            ),
            nodelay: args.nodelay,
            socket_recv_buffer: args.socket_recv_buffer,
            socket_send_buffer: args.socket_send_buffer,
            tls_enabled,
            latency_ms: args.latency_ms,
            latency_jitter_ms: args.latency_jitter_ms,
            max_mbps: args.max_mbps,
            per_conn_mbps: args.per_conn_mbps,
            miss_rate: args.miss_rate,
            aggregate_pacer,
            session_seed_counter: AtomicU64::new(1),
        })
    }

    fn has_response_latency(&self) -> bool {
        self.latency_ms > 0 || self.latency_jitter_ms > 0
    }

    fn has_rate_limit(&self) -> bool {
        self.aggregate_pacer.is_some() || self.per_conn_mbps.is_some()
    }

    fn next_session_rng(&self) -> SessionRng {
        SessionRng::new(self.session_seed_counter.fetch_add(1, Ordering::Relaxed))
    }

    pub fn head_response(&self) -> &[u8] {
        HEAD_RESPONSE
    }

    pub fn stat_response(&self) -> &[u8] {
        STAT_RESPONSE
    }

    pub fn body_response(&self) -> &[u8] {
        &self.body_response
    }

    pub fn article_response(&self) -> &[u8] {
        &self.article_response
    }

    #[cfg(target_os = "linux")]
    fn body_response_memfd(&self) -> Option<(&fs::File, u64, usize)> {
        self.payload_memfd.as_ref().map(|memfd| {
            (
                &memfd.file,
                memfd.body_response_offset,
                memfd.body_response_len,
            )
        })
    }

    #[cfg(target_os = "linux")]
    fn article_response_memfd(&self) -> Option<(&fs::File, u64, usize)> {
        self.payload_memfd.as_ref().map(|memfd| {
            (
                &memfd.file,
                memfd.article_response_offset,
                memfd.article_response_len,
            )
        })
    }

    fn article_payload_for_header(&self, header_len: usize) -> &[u8] {
        prepared_payload_slice(
            self.payload_mode,
            &self.article_payload,
            self.article_bytes,
            header_len,
        )
    }

    fn body_payload_for_header(&self, header_len: usize) -> &[u8] {
        prepared_payload_slice(
            self.payload_mode,
            &self.body_payload,
            self.body_bytes,
            header_len,
        )
    }

    fn article_index(&self) -> Option<&ArticleStoreIndex> {
        self.article_index.as_deref()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
pub fn bind_listener(addr: SocketAddr, backlog: i32, reuse_port: bool) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;

    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }

    #[cfg(not(unix))]
    if reuse_port {
        eprintln!("SO_REUSEPORT requested but this build target does not support it");
    }

    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    TcpListener::from_std(socket.into())
}

#[derive(Debug)]
pub struct Stats {
    started: Instant,
    accepted_connections: AtomicU64,
    refused_connections: AtomicU64,
    active_connections: AtomicUsize,
    commands: AtomicU64,
    pipeline_batches: AtomicU64,
    article_requests: AtomicU64,
    body_requests: AtomicU64,
    bytes_sent: AtomicU64,
    errors: AtomicU64,
}

#[derive(Debug, Default)]
struct SessionStats {
    commands: u64,
    pipeline_batches: u64,
    article_requests: u64,
    body_requests: u64,
    bytes_sent: u64,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            accepted_connections: AtomicU64::new(0),
            refused_connections: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            commands: AtomicU64::new(0),
            pipeline_batches: AtomicU64::new(0),
            article_requests: AtomicU64::new(0),
            body_requests: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            at: Instant::now(),
            accepted_connections: self.accepted_connections.load(Ordering::Relaxed),
            refused_connections: self.refused_connections.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            commands: self.commands.load(Ordering::Relaxed),
            pipeline_batches: self.pipeline_batches.load(Ordering::Relaxed),
            article_requests: self.article_requests.load(Ordering::Relaxed),
            body_requests: self.body_requests.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }

    pub fn print_snapshot(&self, label: &str) {
        let snapshot = self.snapshot();
        snapshot.print(label, self.started, None);
    }

    fn add_session(&self, session: &SessionStats) {
        self.commands.fetch_add(session.commands, Ordering::Relaxed);
        self.pipeline_batches
            .fetch_add(session.pipeline_batches, Ordering::Relaxed);
        self.article_requests
            .fetch_add(session.article_requests, Ordering::Relaxed);
        self.body_requests
            .fetch_add(session.body_requests, Ordering::Relaxed);
        self.bytes_sent
            .fetch_add(session.bytes_sent, Ordering::Relaxed);
    }
    fn publish_session_delta(&self, session: &mut SessionStats) {
        self.add_session(session);
        *session = SessionStats::default();
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Snapshot {
    pub at: Instant,
    pub accepted_connections: u64,
    pub refused_connections: u64,
    pub active_connections: usize,
    pub commands: u64,
    pub pipeline_batches: u64,
    pub article_requests: u64,
    pub body_requests: u64,
    pub bytes_sent: u64,
    pub errors: u64,
}

impl Snapshot {
    pub fn print(self, label: &str, started: Instant, previous: Option<Self>) {
        let elapsed = self.at.duration_since(started).as_secs_f64().max(0.001);
        let window = previous
            .map(|previous| self.at.duration_since(previous.at).as_secs_f64().max(0.001))
            .unwrap_or(elapsed);

        let previous_connections = previous.map_or(0, |snapshot| snapshot.accepted_connections);
        let previous_commands = previous.map_or(0, |snapshot| snapshot.commands);
        let previous_articles = previous.map_or(0, |snapshot| snapshot.article_requests);
        let previous_bodies = previous.map_or(0, |snapshot| snapshot.body_requests);
        let previous_bytes = previous.map_or(0, |snapshot| snapshot.bytes_sent);

        eprintln!(
            "{label} elapsed={elapsed:.1}s active={} conns={} conn/s={:.0} cmds={} cmd/s={:.0} pipeline_batches={} article/s={:.0} body/s={:.0} throughput={:.2} MiB/s refused={} errors={}",
            self.active_connections,
            self.accepted_connections,
            rate(self.accepted_connections - previous_connections, window),
            self.commands,
            rate(self.commands - previous_commands, window),
            self.pipeline_batches,
            rate(self.article_requests - previous_articles, window),
            rate(self.body_requests - previous_bodies, window),
            rate(self.bytes_sent - previous_bytes, window) / (1024.0 * 1024.0),
            self.refused_connections,
            self.errors,
        );
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn report_stats(stats: Arc<Stats>, interval: Duration) {
    let mut ticker = time::interval(interval);
    let mut previous = stats.snapshot();

    loop {
        ticker.tick().await;
        let snapshot = stats.snapshot();
        snapshot.print("stats", stats.started, Some(previous));
        previous = snapshot;
    }
}

pub fn rate(count: u64, seconds: f64) -> f64 {
    count as f64 / seconds
}

#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
fn process_cpu_ticks() -> Option<u64> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    parse_process_cpu_ticks(&stat)
}

#[cfg(target_os = "linux")]
fn parse_process_cpu_ticks(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(") ")?.1;
    let mut fields = after_comm.split_whitespace();
    // The suffix starts at field 3 (state); utime and stime are fields 14 and 15.
    let utime = fields.nth(11)?.parse::<u64>().ok()?;
    let stime = fields.next()?.parse::<u64>().ok()?;
    utime.checked_add(stime)
}

#[cfg(not(target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
fn process_cpu_ticks() -> Option<u64> {
    None
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn cpu_seconds_since(start: Option<u64>) -> f64 {
    let Some(start) = start else {
        return 0.0;
    };
    let Some(end) = process_cpu_ticks() else {
        return 0.0;
    };
    end.saturating_sub(start) as f64 / 100.0
}

#[cfg(target_os = "linux")]
#[cfg_attr(coverage_nightly, coverage(off))]
fn process_rss_kib() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            return value
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(target_os = "macos")]
#[cfg_attr(coverage_nightly, coverage(off))]
fn process_rss_kib() -> u64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if result != 0 {
        return 0;
    }
    let usage = unsafe { usage.assume_init() };
    (usage.ru_maxrss as u64) / 1024
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[cfg_attr(coverage_nightly, coverage(off))]
fn process_rss_kib() -> u64 {
    0
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCommand {
    kind: RequestKind,
    article_id: Option<u64>,
    line_slot: u16,
    message_id: Option<ParsedMessageId>,
    syntax_error: bool,
    authinfo_sasl_base64_error: bool,
    has_transfer_body: bool,
    line_too_long: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedMessageId {
    start: u16,
    len: u16,
}

type CommandBatch = ArrayVec<ParsedCommand, MAX_SERVER_PIPELINE_DEPTH>;

struct CommandLineBatch {
    bytes: Vec<u8>,
    lines: Vec<CommandLineSpan>,
    line_capacity_hint: usize,
}

#[derive(Clone, Copy)]
struct CommandLineSpan {
    start: u32,
    len: u16,
}

impl Default for CommandLineBatch {
    fn default() -> Self {
        Self::with_capacity(MAX_SERVER_PIPELINE_DEPTH)
    }
}

impl CommandLineBatch {
    fn clear(&mut self) {
        self.bytes.clear();
        self.lines.clear();
    }

    fn with_capacity(line_count: usize) -> Self {
        Self {
            bytes: Vec::new(),
            lines: Vec::new(),
            line_capacity_hint: line_count.max(1),
        }
    }

    fn copy_line(&mut self, slot: usize, line: &[u8]) {
        debug_assert_eq!(slot, self.lines.len());
        if self.bytes.capacity() == 0 {
            self.bytes
                .reserve(self.line_capacity_hint.saturating_mul(64));
        }
        if self.lines.capacity() == 0 {
            self.lines.reserve(self.line_capacity_hint);
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(line);
        self.lines.push(CommandLineSpan {
            start: start.try_into().unwrap_or(u32::MAX),
            len: line.len().try_into().unwrap_or(u16::MAX),
        });
    }

    fn line_slice(&self, slot: usize, start: usize, len: usize) -> &[u8] {
        let line = self.line(slot);
        &line[start..start + len]
    }

    fn line(&self, slot: usize) -> &[u8] {
        let span = self.lines[slot];
        let start = span.start as usize;
        let end = start + usize::from(span.len);
        &self.bytes[start..end]
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
async fn read_command_batch<R>(
    reader: &mut BufReader<R>,
    command_line: &mut [u8; MAX_COMMAND_LINE_BYTES],
    mut command_lines: Option<&mut CommandLineBatch>,
    command_batch: &mut CommandBatch,
    max_pipeline_depth: usize,
) -> io::Result<bool>
where
    R: tokio::io::AsyncRead + Unpin,
{
    command_batch.clear();
    if let Some(command_lines) = command_lines.as_deref_mut() {
        command_lines.clear();
    }
    let Some(line_len) = read_crlf_line_into(reader, command_line).await? else {
        return Ok(false);
    };
    push_command(
        reader,
        &command_line[..line_len],
        command_lines.as_deref_mut(),
        command_batch,
    )
    .await?;

    while command_batch.len() < max_pipeline_depth {
        let Some(line_len) = read_buffered_crlf_line_into(reader, command_line) else {
            break;
        };
        push_command(
            reader,
            &command_line[..line_len],
            command_lines.as_deref_mut(),
            command_batch,
        )
        .await?;
    }

    Ok(true)
}

fn read_buffered_crlf_line_into<R>(
    reader: &mut BufReader<R>,
    line: &mut [u8; MAX_COMMAND_LINE_BYTES],
) -> Option<usize>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let available = reader.buffer();
    let take = find_crlf_line_end(available, 0)?;
    if take > line.len() {
        reader.consume(take);
        line[..14].copy_from_slice(b"DATE too-long\n");
        return Some(14);
    }

    line[..take].copy_from_slice(&available[..take]);
    reader.consume(take);
    Some(take)
}

async fn read_crlf_line_into<R>(reader: &mut R, line: &mut [u8]) -> io::Result<Option<usize>>
where
    R: AsyncBufRead + Unpin,
{
    let mut len = 0;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if len == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated line",
            ));
        }

        let take = memchr::memchr(b'\n', available).map_or(available.len(), |index| index + 1);
        if len + take > line.len() {
            reader.consume(take);
            line[..14].copy_from_slice(b"DATE too-long\n");
            return Ok(Some(14));
        }

        line[len..len + take].copy_from_slice(&available[..take]);
        reader.consume(take);
        len += take;

        if line[..len].ends_with(b"\n") {
            return Ok(Some(len));
        }
    }
}

async fn push_command<R>(
    reader: &mut BufReader<R>,
    line: &[u8],
    command_lines: Option<&mut CommandLineBatch>,
    command_batch: &mut CommandBatch,
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let line_slot = command_batch.len();
    let mut command = parse_command_line(line, line_slot);
    if let Some(command_lines) = command_lines {
        command_lines.copy_line(line_slot, line);
    }
    if should_read_transfer_body(reader, line, &command) {
        read_dot_terminated_body(reader).await?;
        command.has_transfer_body = true;
    }
    command_batch.push(command);
    Ok(())
}

fn should_read_transfer_body<R>(reader: &BufReader<R>, line: &[u8], command: &ParsedCommand) -> bool
where
    R: AsyncRead,
{
    if matches!(command.kind, RequestKind::TakeThis) || is_known_transfer_command(line, b"TAKETHIS")
    {
        return true;
    }
    if !(matches!(command.kind, RequestKind::Post | RequestKind::Ihave)
        || is_known_transfer_command(line, b"POST")
        || is_known_transfer_command(line, b"IHAVE"))
    {
        return false;
    }
    // Only bytes already in the BufReader count. fill_buf would wait for the
    // next socket read, and a client that holds the article until 340 or 335
    // never sends those bytes after 440 or 435.
    let next_line = reader
        .buffer()
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    next_line.contains(&b':')
}

fn next_batch_line_contains_colon(input: &[u8], start: usize) -> bool {
    let Some(rest) = input.get(start..) else {
        return false;
    };
    let line_end = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(rest.len(), |index| index + 1);
    rest[..line_end].contains(&b':')
}

fn is_known_transfer_command(line: &[u8], verb: &[u8]) -> bool {
    let line = strip_complete_crlf_line(line).unwrap_or(line);
    let verb_end = line
        .iter()
        .position(|byte| byte.is_ascii_whitespace())
        .unwrap_or(line.len());
    line[..verb_end].eq_ignore_ascii_case(verb)
}

fn parse_command_line(line: &[u8], line_slot: usize) -> ParsedCommand {
    if let Some(command) = parse_fast_article_message_id_command(line, line_slot) {
        return command;
    }

    let request = RequestLine::parse(line);
    ParsedCommand {
        kind: request.kind(),
        article_id: parse_article_id_arg(request.args()),
        line_slot: line_slot.try_into().unwrap_or(u16::MAX),
        message_id: parsed_message_id_range(line, request.message_id()),
        syntax_error: matches!(request.kind(), RequestKind::Unknown)
            && (is_known_command_line(line)
                || !protocol::command_line_has_valid_generic_syntax(line)),
        authinfo_sasl_base64_error: authinfo_sasl_initial_response_base64_error(
            request.verb(),
            request.args(),
        ),
        has_transfer_body: false,
        line_too_long: command_line_is_too_long(line),
    }
}

fn parse_fast_article_message_id_command(line: &[u8], line_slot: usize) -> Option<ParsedCommand> {
    let line = line.strip_suffix(CRLF)?;
    let message_id = line.strip_prefix(b"ARTICLE ")?;
    if !message_id_is_valid_bytes(message_id) {
        return None;
    }
    Some(ParsedCommand {
        kind: RequestKind::Article,
        article_id: None,
        line_slot: line_slot.try_into().ok()?,
        message_id: Some(ParsedMessageId {
            start: b"ARTICLE ".len().try_into().ok()?,
            len: message_id.len().try_into().ok()?,
        }),
        syntax_error: false,
        authinfo_sasl_base64_error: false,
        has_transfer_body: false,
        line_too_long: false,
    })
}

fn message_id_is_valid_bytes(value: &[u8]) -> bool {
    (3..=250).contains(&value.len())
        && value.first() == Some(&b'<')
        && value.last() == Some(&b'>')
        && value[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(*byte, 0x21..=0x3d | 0x3f..=0x7e))
}

fn authinfo_sasl_initial_response_base64_error(verb: &[u8], args: &[u8]) -> bool {
    if !verb.eq_ignore_ascii_case(b"AUTHINFO") {
        return false;
    }
    let mut parts = command_tokens(args);
    let (Some(subcommand), Some(mechanism), Some(initial_response), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    subcommand.eq_ignore_ascii_case(b"SASL")
        && protocol::validate_sasl_mechanism(mechanism).is_ok()
        && protocol::validate_sasl_base64(initial_response).is_err()
}

fn command_line_is_too_long(line: &[u8]) -> bool {
    line == b"DATE too-long\n"
        || ((line.len() > protocol::MAX_INITIAL_RESPONSE_LINE_BYTES
            || command_argument_len(line)
                .is_some_and(|len| len > protocol::MAX_COMMAND_ARGUMENT_BYTES))
            && !line_is_authinfo_sasl(line))
}

fn line_is_authinfo_sasl(line: &[u8]) -> bool {
    let line = strip_complete_crlf_line(line).unwrap_or(line);
    let line = trim_command_eol_ws(line);
    let mut parts = command_tokens(line);
    matches!(
        (parts.next(), parts.next()),
        (Some(command), Some(subcommand))
            if command.eq_ignore_ascii_case(b"AUTHINFO")
                && subcommand.eq_ignore_ascii_case(b"SASL")
    )
}

fn command_argument_len(line: &[u8]) -> Option<usize> {
    let line = strip_complete_crlf_line(line).unwrap_or(line);
    let line = trim_command_eol_ws(line);
    let split = line.iter().position(|byte| is_command_ws(*byte))?;
    Some(skip_command_ws(&line[split..]).len())
}

fn is_known_command_line(line: &[u8]) -> bool {
    let line = strip_complete_crlf_line(line).unwrap_or(line);
    let verb_end = line
        .iter()
        .position(|byte| byte.is_ascii_whitespace())
        .unwrap_or(line.len());
    let verb = &line[..verb_end];
    [
        b"ARTICLE".as_slice(),
        b"AUTHINFO",
        b"BODY",
        b"CAPABILITIES",
        b"CHECK",
        b"DATE",
        b"GROUP",
        b"HDR",
        b"HEAD",
        b"HELP",
        b"IHAVE",
        b"LAST",
        b"LIST",
        b"LISTGROUP",
        b"MODE",
        b"NEWGROUPS",
        b"NEWNEWS",
        b"NEXT",
        b"OVER",
        b"POST",
        b"QUIT",
        b"STARTTLS",
        b"STAT",
        b"TAKETHIS",
        b"XHDR",
        b"XOVER",
    ]
    .iter()
    .any(|known| verb.eq_ignore_ascii_case(known))
}

fn is_known_request_syntax_error(request: RequestLine<'_>) -> bool {
    matches!(request.kind(), RequestKind::Unknown)
        && (is_known_command_line(request.verb())
            || !protocol::request_line_has_valid_generic_command_syntax(request))
}

fn parsed_message_id_range(
    line: &[u8],
    message_id: Option<MessageId<'_>>,
) -> Option<ParsedMessageId> {
    let message_id = message_id?;
    let message_id_bytes = message_id.as_str().as_bytes();
    let line_start = line.as_ptr() as usize;
    let message_start = message_id_bytes.as_ptr() as usize;
    let start = message_start.checked_sub(line_start)?;
    if start + message_id_bytes.len() > line.len() {
        return None;
    }
    Some(ParsedMessageId {
        start: start.try_into().ok()?,
        len: message_id_bytes.len().try_into().ok()?,
    })
}

fn command_message_id<'a>(
    command: &ParsedCommand,
    command_lines: &'a CommandLineBatch,
) -> Option<MessageId<'a>> {
    let bytes = command_message_id_bytes(command, command_lines)?;
    let value = std::str::from_utf8(bytes).ok()?;
    Some(MessageId::from_validated_borrowed(value))
}

fn command_message_id_bytes<'a>(
    command: &ParsedCommand,
    command_lines: &'a CommandLineBatch,
) -> Option<&'a [u8]> {
    let message_id = command.message_id?;
    let line_slot = usize::from(command.line_slot);
    Some(command_lines.line_slice(
        line_slot,
        usize::from(message_id.start),
        usize::from(message_id.len),
    ))
}

fn is_command_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn skip_command_ws(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|byte| !is_command_ws(*byte))
        .unwrap_or(line.len());
    &line[start..]
}

fn trim_command_eol_ws(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .rposition(|byte| !is_command_ws(*byte))
        .map_or(0, |index| index + 1);
    &line[..end]
}

fn command_tokens(args: &[u8]) -> impl Iterator<Item = &[u8]> {
    args.split(|byte| is_command_ws(*byte))
        .filter(|token| !token.is_empty())
}

fn command_args<'a>(
    command: &ParsedCommand,
    command_lines: Option<&'a CommandLineBatch>,
) -> Option<&'a [u8]> {
    let command_lines = command_lines?;
    let line_slot = usize::from(command.line_slot);
    let line = command_lines.line(line_slot);
    let line = strip_complete_crlf_line(line).unwrap_or(line);
    let split = line.iter().position(|byte| is_command_ws(*byte))?;
    Some(skip_command_ws(&line[split..]))
}

fn split_command_arg_once(args: &[u8]) -> Option<(&[u8], &[u8])> {
    let args = skip_command_ws(args);
    if args.is_empty() {
        return None;
    }
    let split = args.iter().position(|byte| is_command_ws(*byte))?;
    let head = &args[..split];
    let tail = skip_command_ws(&args[split..]);
    Some((head, tail))
}

fn first_command_arg(args: &[u8]) -> Option<&[u8]> {
    let args = skip_command_ws(args);
    if args.is_empty() {
        return None;
    }
    let end = args
        .iter()
        .position(|byte| is_command_ws(*byte))
        .unwrap_or(args.len());
    Some(&args[..end])
}

fn nth_command_arg(args: &[u8], index: usize) -> Option<&[u8]> {
    command_tokens(args).nth(index)
}

fn command_arg_count(args: &[u8]) -> usize {
    command_tokens(args).count()
}

fn list_active_response(args: &[u8]) -> &'static [u8] {
    let matches_comp = args.is_empty() || wildmat_matches(args, b"comp.lang.rust");
    let matches_alt = args.is_empty() || wildmat_matches(args, b"alt.test");
    let matches_empty = args.is_empty() || wildmat_matches(args, b"empty.test");
    match (matches_comp, matches_alt, matches_empty) {
        (true, true, true) => LIST_RESPONSE,
        (true, true, false) => LIST_ACTIVE_COMP_ALT_RESPONSE,
        (true, false, true) => LIST_ACTIVE_COMP_EMPTY_GROUP_RESPONSE,
        (true, false, false) => LIST_ACTIVE_COMP_RESPONSE,
        (false, true, true) => LIST_ACTIVE_ALT_EMPTY_GROUP_RESPONSE,
        (false, true, false) => LIST_ACTIVE_ALT_RESPONSE,
        (false, false, true) => LIST_ACTIVE_EMPTY_GROUP_RESPONSE,
        (false, false, false) => LIST_EMPTY_RESPONSE,
    }
}

fn list_active_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> &'a [u8] {
    format_active_group_response_into(
        response,
        b"215 list of newsgroups follows\r\n",
        args,
        index,
        |response, group_name, group| {
            let low = group.article_numbers.first().copied().unwrap_or(0);
            let high = group.article_numbers.last().copied().unwrap_or(0);
            write!(response, "{group_name} {high} {low} y\r\n").expect("write to Vec cannot fail");
        },
    )
}

fn list_active_times_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> &'a [u8] {
    format_active_group_response_into(
        response,
        b"215 information follows\r\n",
        args,
        index,
        |response, group_name, group| {
            write!(
                response,
                "{group_name} {} bench@nntpbench.local\r\n",
                group.active_time
            )
            .expect("write to Vec cannot fail");
        },
    )
}

fn list_newsgroups_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> &'a [u8] {
    format_active_group_response_into(
        response,
        b"215 information follows\r\n",
        args,
        index,
        |response, group_name, _group| {
            write!(response, "{group_name} article_dir-backed group\r\n")
                .expect("write to Vec cannot fail");
        },
    )
}

fn newgroups_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> &'a [u8] {
    let cutoff = newgroups_datetime_timestamp(args);
    response.clear();
    response.extend_from_slice(b"231 list of new newsgroups follows\r\n");
    for (group_name, group) in &index.groups {
        if cutoff.is_some_and(|cutoff| group.active_time < cutoff) {
            continue;
        }
        let low = group.article_numbers.first().copied().unwrap_or(0);
        let high = group.article_numbers.last().copied().unwrap_or(0);
        write!(response, "{group_name} {high} {low} y\r\n").expect("write to Vec cannot fail");
    }
    response.extend_from_slice(b".\r\n");
    response.as_slice()
}

fn newnews_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> &'a [u8] {
    let cutoff = newnews_datetime_timestamp(args);
    let wildmat = first_command_arg(args).unwrap_or_default();
    response.clear();
    response.extend_from_slice(b"230 list of new articles follows\r\n");
    let mut seen = BTreeMap::<u64, Arc<str>>::new();
    for (article_id, entry) in &index.articles_by_number {
        if cutoff.is_some_and(|cutoff| entry.date_key.unwrap_or(0) < cutoff) {
            continue;
        }
        if !wildmat.is_empty()
            && !entry
                .newsgroups
                .iter()
                .any(|group| wildmat_matches(wildmat, group.as_bytes()))
        {
            continue;
        }
        seen.insert(*article_id, entry.message_id.clone());
    }
    for message_id in seen.values() {
        write!(response, "{message_id}\r\n").expect("write to Vec cannot fail");
    }
    response.extend_from_slice(b".\r\n");
    response.as_slice()
}

fn format_active_group_response_into<'a, F>(
    response: &'a mut Vec<u8>,
    prefix: &[u8],
    args: &[u8],
    index: &ArticleStoreIndex,
    mut format_line: F,
) -> &'a [u8]
where
    F: FnMut(&mut Vec<u8>, &str, &ArticleStoreGroup),
{
    response.extend_from_slice(prefix);
    for (group_name, group) in &index.groups {
        if !args.is_empty() && !wildmat_matches(args, group_name.as_bytes()) {
            continue;
        }
        format_line(response, group_name.as_ref(), group);
    }
    response.extend_from_slice(b".\r\n");
    response.as_slice()
}

fn list_variant_wildmat_args(kind: RequestKind, args: &[u8]) -> &[u8] {
    match kind {
        RequestKind::ListActive => strip_list_variant_args(args, b"ACTIVE"),
        RequestKind::ListActiveTimes => strip_list_variant_args(args, b"ACTIVE.TIMES"),
        RequestKind::ListNewsgroups => strip_list_variant_args(args, b"NEWSGROUPS"),
        _ => args,
    }
}

fn strip_list_variant_args<'a>(args: &'a [u8], keyword: &[u8]) -> &'a [u8] {
    if args.eq_ignore_ascii_case(keyword) {
        return b"";
    }
    if let Some((first, rest)) = split_command_arg_once(args)
        && first.eq_ignore_ascii_case(keyword)
    {
        return rest;
    }
    args
}

fn list_active_times_response(args: &[u8]) -> &'static [u8] {
    list_info_response_for_groups(args, LIST_ACTIVE_TIMES_RESPONSES)
}

fn list_newsgroups_response(args: &[u8]) -> &'static [u8] {
    list_info_response_for_groups(args, LIST_NEWSGROUPS_RESPONSES)
}

#[derive(Clone, Copy)]
struct ListInfoResponses {
    full: &'static [u8],
    comp_alt: &'static [u8],
    comp: &'static [u8],
    alt: &'static [u8],
    empty: &'static [u8],
    comp_empty: &'static [u8],
    alt_empty: &'static [u8],
}

const LIST_ACTIVE_TIMES_RESPONSES: ListInfoResponses = ListInfoResponses {
    full: LIST_ACTIVE_TIMES_RESPONSE,
    comp_alt: LIST_ACTIVE_TIMES_COMP_ALT_RESPONSE,
    comp: LIST_ACTIVE_TIMES_COMP_RESPONSE,
    alt: LIST_ACTIVE_TIMES_ALT_RESPONSE,
    empty: LIST_ACTIVE_TIMES_EMPTY_GROUP_RESPONSE,
    comp_empty: LIST_ACTIVE_TIMES_COMP_EMPTY_GROUP_RESPONSE,
    alt_empty: LIST_ACTIVE_TIMES_ALT_EMPTY_GROUP_RESPONSE,
};

const LIST_NEWSGROUPS_RESPONSES: ListInfoResponses = ListInfoResponses {
    full: LIST_NEWSGROUPS_RESPONSE,
    comp_alt: LIST_NEWSGROUPS_COMP_ALT_RESPONSE,
    comp: LIST_NEWSGROUPS_COMP_RESPONSE,
    alt: LIST_NEWSGROUPS_ALT_RESPONSE,
    empty: LIST_NEWSGROUPS_EMPTY_GROUP_RESPONSE,
    comp_empty: LIST_NEWSGROUPS_COMP_EMPTY_GROUP_RESPONSE,
    alt_empty: LIST_NEWSGROUPS_ALT_EMPTY_GROUP_RESPONSE,
};

fn list_info_response_for_groups(args: &[u8], responses: ListInfoResponses) -> &'static [u8] {
    let matches_comp = args.is_empty() || wildmat_matches(args, b"comp.lang.rust");
    let matches_alt = args.is_empty() || wildmat_matches(args, b"alt.test");
    let matches_empty = args.is_empty() || wildmat_matches(args, b"empty.test");
    match (matches_comp, matches_alt, matches_empty) {
        (true, true, true) => responses.full,
        (true, true, false) => responses.comp_alt,
        (true, false, true) => responses.comp_empty,
        (true, false, false) => responses.comp,
        (false, true, true) => responses.alt_empty,
        (false, true, false) => responses.alt,
        (false, false, true) => responses.empty,
        (false, false, false) => LIST_INFO_EMPTY_RESPONSE,
    }
}

fn wildmat_matches(patterns: &[u8], group: &[u8]) -> bool {
    let Ok(patterns) = std::str::from_utf8(patterns) else {
        return false;
    };
    let Ok(group) = std::str::from_utf8(group) else {
        return false;
    };
    let mut matched = None;
    for pattern in patterns.split(',') {
        let (negated, pattern) = pattern
            .strip_prefix('!')
            .map_or((false, pattern), |pattern| (true, pattern));
        if wildmat_pattern_matches(pattern, group) {
            matched = Some(!negated);
        }
    }
    matched.unwrap_or(false)
}

fn wildmat_pattern_matches(pattern: &str, group: &str) -> bool {
    fn split_first_char(value: &str) -> Option<(char, &str)> {
        let mut chars = value.chars();
        let ch = chars.next()?;
        Some((ch, chars.as_str()))
    }

    fn matches_from(pattern: &str, group: &str) -> bool {
        match (split_first_char(pattern), split_first_char(group)) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(('*', rest)), _) => {
                matches_from(rest, group)
                    || split_first_char(group)
                        .is_some_and(|(_, group_rest)| matches_from(pattern, group_rest))
            }
            (Some(('?', rest)), Some((_, group_rest))) => matches_from(rest, group_rest),
            (Some((expected, rest)), Some((actual, group_rest))) if expected == actual => {
                matches_from(rest, group_rest)
            }
            _ => false,
        }
    }

    matches_from(pattern, group)
}

fn newnews_response(args: &[u8]) -> &'static [u8] {
    if newnews_datetime_key(args).is_some_and(|datetime| datetime >= FAR_FUTURE_DATETIME_KEY) {
        return NEWNEWS_EMPTY_RESPONSE;
    }
    let wildmat = first_command_arg(args).unwrap_or_default();
    if wildmat.is_empty() || wildmat_matches(wildmat, b"alt.test") {
        NEWNEWS_RESPONSE
    } else {
        NEWNEWS_EMPTY_RESPONSE
    }
}

fn newgroups_datetime_key(args: &[u8]) -> Option<u64> {
    let date = first_command_arg(args)?;
    let time = nth_command_arg(args, 1)?;
    normalized_nntp_datetime_key(date, time, current_utc_year())
}

fn newnews_datetime_key(args: &[u8]) -> Option<u64> {
    let date = nth_command_arg(args, 1)?;
    let time = nth_command_arg(args, 2)?;
    normalized_nntp_datetime_key(date, time, current_utc_year())
}

fn newgroups_datetime_timestamp(args: &[u8]) -> Option<u64> {
    let date = first_command_arg(args)?;
    let time = nth_command_arg(args, 1)?;
    nntp_datetime_timestamp(date, time, current_utc_year())
}

fn newnews_datetime_timestamp(args: &[u8]) -> Option<u64> {
    let date = nth_command_arg(args, 1)?;
    let time = nth_command_arg(args, 2)?;
    nntp_datetime_timestamp(date, time, current_utc_year())
}

fn normalized_nntp_datetime_key(date: &[u8], time: &[u8], current_year: u16) -> Option<u64> {
    let date = u64::from(normalized_nntp_date_key(date, current_year)?);
    if time.len() != 6 || !time.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let time = u64::from(parse_ascii_decimal_u32(time)?);
    Some(date * 1_000_000 + time)
}

fn nntp_datetime_timestamp(date: &[u8], time: &[u8], current_year: u16) -> Option<u64> {
    let date_key = normalized_nntp_date_key(date, current_year)?;
    if time.len() != 6 || !time.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year = i32::try_from(date_key / 10_000).ok()?;
    let month = (date_key / 100) % 100;
    let day = (date_key % 100) as i32;
    let hour = parse_ascii_decimal_u32(&time[..2])?;
    let minute = parse_ascii_decimal_u32(&time[2..4])?;
    let second = parse_ascii_decimal_u32(&time[4..6])?;
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour * 3600 + minute * 60 + second))
        .and_then(|seconds| (seconds >= 0).then_some(seconds as u64))
}

fn normalized_nntp_date_key(date: &[u8], current_year: u16) -> Option<u32> {
    if !matches!(date.len(), 6 | 8) || !date.iter().all(u8::is_ascii_digit) {
        return None;
    }

    let (year, month, day) = if date.len() == 8 {
        (
            parse_ascii_decimal(&date[..4])?,
            parse_ascii_decimal(&date[4..6])?,
            parse_ascii_decimal(&date[6..])?,
        )
    } else {
        let short_year = parse_ascii_decimal(&date[..2])?;
        let current_century = current_year / 100 * 100;
        let current_short_year = current_year % 100;
        let year = if short_year <= current_short_year {
            current_century + short_year
        } else {
            current_century.saturating_sub(100) + short_year
        };
        (
            year,
            parse_ascii_decimal(&date[2..4])?,
            parse_ascii_decimal(&date[4..])?,
        )
    };

    Some(u32::from(year) * 10_000 + u32::from(month) * 100 + u32::from(day))
}

fn parse_ascii_decimal(value: &[u8]) -> Option<u16> {
    value.iter().try_fold(0_u16, |acc, byte| {
        Some(acc * 10 + u16::from(byte.checked_sub(b'0')?))
    })
}

fn parse_ascii_decimal_u32(value: &[u8]) -> Option<u32> {
    value.iter().try_fold(0_u32, |acc, byte| {
        Some(acc * 10 + u32::from(byte.checked_sub(b'0')?))
    })
}

fn article_selector_error(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    config: &ServerConfig,
    current_selector_allowed: bool,
) -> Option<&'static [u8]> {
    let index = config.article_index();
    let args = command_args(command, command_lines).unwrap_or_default();
    if args.is_empty() && current_selector_allowed {
        if !session_state.group_selected {
            return Some(b"412 no newsgroup selected\r\n");
        }
        if session_state.current_article.is_none() {
            return Some(b"420 no current article selected\r\n");
        }
        return None;
    }
    if command.article_id.is_some() && !session_state.group_selected {
        return Some(b"412 no newsgroup selected\r\n");
    }
    if command
        .article_id
        .is_some_and(|article_id| !session_state.current_group_contains(article_id, index))
    {
        return Some(b"423 no article with that number\r\n");
    }
    if let Some(index) = index {
        if let Some(message_id) = command_lines.and_then(|lines| command_message_id(command, lines))
            && index.article_entry_for_message_id(&message_id).is_none()
            && !stored_article_message_id_exists(config, &message_id)
        {
            return Some(b"430 no article with that message-id\r\n");
        }
    } else if command.message_id.is_some()
        && command_lines.is_none()
        && contains_subslice(args, b"missing")
    {
        return Some(b"430 no article with that message-id\r\n");
    }
    None
}

fn overview_selector_error(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    index: Option<&ArticleStoreIndex>,
) -> Option<&'static [u8]> {
    let args = command_args(command, command_lines).unwrap_or_default();
    if matches!(command.kind, RequestKind::Hdr | RequestKind::Xhdr)
        && header_query_name_from_args(args).is_some_and(|header| !hdr_field_is_supported(header))
    {
        return Some(b"503 HDR field unavailable\r\n");
    }
    let current_selector = match command.kind {
        RequestKind::Over | RequestKind::Xover => args.is_empty(),
        RequestKind::Hdr | RequestKind::Xhdr => command_arg_count(args) == 1,
        _ => false,
    };
    if current_selector {
        if !session_state.group_selected {
            return Some(b"412 no newsgroup selected\r\n");
        }
        if session_state.current_article.is_none() {
            return Some(b"420 no current article selected\r\n");
        }
        return None;
    }
    let selector = overview_selector_arg(command.kind, args);
    if selector.is_some_and(overview_selector_requires_group) && !session_state.group_selected {
        return Some(b"412 no newsgroup selected\r\n");
    }
    if selector.is_some_and(|selector| {
        overview_selector_is_range(selector)
            && !overview_selector_range_selects_articles(
                selector,
                session_state.current_group_articles(index).unwrap_or(&[]),
            )
    }) {
        if legacy_overview_uses_420_for_missing_range(command.kind) {
            return Some(b"420 no article(s) selected\r\n");
        }
        return Some(b"423 no articles in that range\r\n");
    }
    if selector.is_some_and(|selector| {
        selector.iter().all(|byte| byte.is_ascii_digit())
            && std::str::from_utf8(selector)
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|article_id| !session_state.current_group_contains(article_id, index))
    }) || command
        .article_id
        .is_some_and(|article_id| !session_state.current_group_contains(article_id, index))
    {
        if legacy_overview_uses_420_for_missing_range(command.kind) {
            return Some(b"420 no article(s) selected\r\n");
        }
        return Some(b"423 no article with that number\r\n");
    }
    if (command.message_id.is_some() || selector.is_some_and(|value| value.starts_with(b"<")))
        && contains_subslice(args, b"missing")
    {
        return Some(b"430 no article with that message-id\r\n");
    }
    None
}

fn legacy_overview_uses_420_for_missing_range(kind: RequestKind) -> bool {
    matches!(kind, RequestKind::Xover | RequestKind::Xhdr)
}

fn overview_selector_requires_group(selector: &[u8]) -> bool {
    !selector.starts_with(b"<")
}

fn overview_selector_arg(kind: RequestKind, args: &[u8]) -> Option<&[u8]> {
    match kind {
        RequestKind::Over | RequestKind::Xover if !args.is_empty() => Some(args),
        RequestKind::Hdr | RequestKind::Xhdr => nth_command_arg(args, 1),
        _ => None,
    }
}

fn over_response_for_args(args: &[u8]) -> &'static [u8] {
    if overview_selector_is_message_id(args) {
        OVER_MESSAGE_ID_RESPONSE
    } else if overview_selector_includes_first_through_third(args) {
        OVER_ALL_RESPONSE
    } else if overview_selector_includes_first_two(args) {
        OVER_RANGE_RESPONSE
    } else if overview_selector_includes_second_and_third(args) {
        OVER_2_PLUS_RESPONSE
    } else if overview_selector_selects_second_only(args) {
        OVER_2_RESPONSE
    } else if overview_selector_selects_third_only(args) {
        OVER_3_RESPONSE
    } else {
        OVER_RESPONSE
    }
}

fn xover_response_for_args(args: &[u8]) -> &'static [u8] {
    if args.is_empty() {
        OVER_RESPONSE
    } else if overview_selector_is_message_id(args) {
        OVER_MESSAGE_ID_RESPONSE
    } else if overview_selector_includes_first_through_third(args) {
        OVER_ALL_RESPONSE
    } else if overview_selector_includes_first_two(args) {
        OVER_RANGE_RESPONSE
    } else if overview_selector_includes_second_and_third(args) {
        OVER_2_PLUS_RESPONSE
    } else if overview_selector_selects_second_only(args) {
        OVER_2_RESPONSE
    } else if overview_selector_selects_third_only(args) {
        OVER_3_RESPONSE
    } else {
        XOVER_RESPONSE
    }
}

fn overview_selector_selects_second_only(selector: &[u8]) -> bool {
    if selector == b"2" {
        return true;
    }
    listgroup_range_bounds(selector).is_some_and(|(start, end)| start == 2 && end == Some(2))
}

fn overview_selector_selects_third_only(selector: &[u8]) -> bool {
    if selector == b"3" {
        return true;
    }
    listgroup_range_bounds(selector).is_some_and(|(start, end)| start == 3 && end == Some(3))
}

fn overview_selector_selects_first_only(selector: &[u8]) -> bool {
    selector == b"1"
}

fn overview_selector_includes_first_through_third(selector: &[u8]) -> bool {
    overview_selector_range_covers(selector, 1, 3)
}

fn overview_selector_includes_first_two(selector: &[u8]) -> bool {
    overview_selector_range_covers(selector, 1, 2)
}

fn overview_selector_includes_second_and_third(selector: &[u8]) -> bool {
    overview_selector_range_covers(selector, 2, 3)
}

fn overview_selector_range_covers(selector: &[u8], first: u64, last: u64) -> bool {
    let Ok(selector) = std::str::from_utf8(selector) else {
        return false;
    };
    let Some((start, end)) = selector.split_once('-') else {
        return false;
    };
    let Ok(start) = start.parse::<u64>() else {
        return false;
    };
    let end = if end.is_empty() {
        u64::MAX
    } else {
        match end.parse::<u64>() {
            Ok(end) => end,
            Err(_) => return false,
        }
    };
    start <= first && end >= last
}

fn overview_selector_is_range(selector: &[u8]) -> bool {
    selector.contains(&b'-')
}

fn overview_selector_range_selects_articles(selector: &[u8], articles: &[u64]) -> bool {
    let Some((start, end)) = listgroup_range_bounds(selector) else {
        return false;
    };
    let end = end.unwrap_or(u64::MAX);
    articles
        .iter()
        .any(|article| (*article >= start) && (*article <= end))
}

fn overview_selector_is_message_id(selector: &[u8]) -> bool {
    selector.starts_with(b"<")
}

fn listgroup_state_error(args: &[u8], session_state: &SessionState) -> Option<&'static [u8]> {
    if listgroup_explicit_group_arg(args)
        .is_some_and(|group| fixture_group_from_name(group).is_none())
    {
        return Some(b"411 no such newsgroup\r\n");
    }
    if !session_state.group_selected && args.is_empty() {
        return Some(b"412 no newsgroup selected\r\n");
    }
    None
}

fn listgroup_explicit_group_arg(args: &[u8]) -> Option<&[u8]> {
    first_command_arg(args)
}

fn fixture_group_from_name(name: &[u8]) -> Option<FixtureGroup> {
    if name.eq_ignore_ascii_case(b"alt.test") {
        Some(FixtureGroup::AltTest)
    } else if name.eq_ignore_ascii_case(b"comp.lang.rust") {
        Some(FixtureGroup::CompLangRust)
    } else if name.eq_ignore_ascii_case(b"empty.test") {
        Some(FixtureGroup::EmptyTest)
    } else {
        None
    }
}

impl FixtureGroup {
    const fn article_count(self) -> u64 {
        match self {
            Self::AltTest => 3,
            Self::CompLangRust => 1,
            Self::EmptyTest => 0,
        }
    }

    const fn article_numbers(self) -> &'static [u64] {
        match self {
            Self::AltTest => &[1, 2, 3],
            Self::CompLangRust => &[1],
            Self::EmptyTest => &[],
        }
    }

    const fn first_article(self) -> Option<u64> {
        match self {
            Self::AltTest | Self::CompLangRust => Some(1),
            Self::EmptyTest => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::AltTest => "alt.test",
            Self::CompLangRust => "comp.lang.rust",
            Self::EmptyTest => "empty.test",
        }
    }
}

fn listgroup_selected_group(
    args: &[u8],
    current_group: Option<FixtureGroup>,
) -> Option<FixtureGroup> {
    listgroup_explicit_group_arg(args)
        .and_then(fixture_group_from_name)
        .or(current_group)
}

fn group_response_for_group(group: FixtureGroup) -> &'static [u8] {
    match group {
        FixtureGroup::AltTest => GROUP_RESPONSE,
        FixtureGroup::CompLangRust => GROUP_COMP_RESPONSE,
        FixtureGroup::EmptyTest => GROUP_EMPTY_RESPONSE,
    }
}

fn group_response_for_args(args: &[u8]) -> &'static [u8] {
    fixture_group_from_name(args)
        .map(group_response_for_group)
        .unwrap_or(b"411 no such newsgroup\r\n")
}

fn group_response_for_args_with_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    index: &ArticleStoreIndex,
) -> Option<group_response_framing::CompleteGroupResponse<'a>> {
    let group_name = std::str::from_utf8(args).ok()?.trim();
    if let Some(articles) = index.article_numbers_for_group(group_name) {
        return Some(group_response_framing::write_group_response(
            response, group_name, articles,
        ));
    }
    fixture_group_from_name(args).map(|group| {
        group_response_framing::write_group_response(
            response,
            group.name(),
            group.article_numbers(),
        )
    })
}

fn benchmark_article_store_index() -> &'static ArticleStoreIndex {
    static INDEX: std::sync::OnceLock<ArticleStoreIndex> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| ArticleStoreIndex {
        groups: BTreeMap::from([(
            Arc::<str>::from("alt.test"),
            ArticleStoreGroup {
                article_numbers: Box::new([1, 2, 3]),
                active_time: 0,
            },
        )]),
        articles_by_number: BTreeMap::new(),
        articles_by_message_id: HashMap::new(),
    })
}

#[doc(hidden)]
pub fn bench_format_indexed_group_response(response: &mut Vec<u8>) -> usize {
    let complete = group_response_for_args_with_index_into(
        response,
        b"alt.test",
        benchmark_article_store_index(),
    )
    .expect("indexed group must exist");
    complete.as_bytes().len()
}

fn last_response_for_article(article_id: u64) -> &'static [u8] {
    match article_id {
        1 => LAST_RESPONSE,
        2 => NAVIGATION_ARTICLE_2_RESPONSE,
        _ => b"423 no article with that number\r\n",
    }
}

fn next_response_for_article(article_id: u64) -> &'static [u8] {
    match article_id {
        2 => NEXT_RESPONSE,
        3 => NAVIGATION_ARTICLE_3_RESPONSE,
        _ => b"423 no article with that number\r\n",
    }
}

fn listgroup_response_for_args(args: &[u8], current_group: Option<FixtureGroup>) -> &'static [u8] {
    if listgroup_explicit_group_arg(args)
        .is_some_and(|group| fixture_group_from_name(group).is_none())
    {
        return b"411 no such newsgroup\r\n";
    }
    let group = listgroup_selected_group(args, current_group).unwrap_or(FixtureGroup::AltTest);
    let range = listgroup_range_arg(args);
    if group == FixtureGroup::EmptyTest {
        return LISTGROUP_EMPTY_GROUP_RESPONSE;
    }
    if group == FixtureGroup::CompLangRust {
        if range.is_some_and(|range| !listgroup_range_selects_articles(range, group)) {
            return LISTGROUP_COMP_EMPTY_RESPONSE;
        }
        return LISTGROUP_COMP_RESPONSE;
    }
    if let Some(range) = range {
        if !listgroup_range_selects_articles(range, group) {
            return LISTGROUP_EMPTY_RESPONSE;
        }
        if listgroup_range_starts_at_second(range) {
            return LISTGROUP_2_3_RESPONSE;
        }
    }
    LISTGROUP_RESPONSE
}

fn build_navigation_article_response_into<'a>(
    response: &'a mut Vec<u8>,
    index: &ArticleStoreIndex,
    article_id: u64,
) -> io::Result<&'a [u8]> {
    let entry = index.article_entry(article_id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "navigation article not found in article store index",
        )
    })?;
    response.clear();
    write!(
        response,
        "223 {} {} article retrieved - request text separately\r\n",
        article_id, entry.message_id
    )
    .expect("write to Vec cannot fail");
    Ok(response.as_slice())
}

fn listgroup_response_for_args_with_index_into<'a>(
    response: &'a mut Vec<u8>,
    args: &[u8],
    current_group: Option<&str>,
    index: &ArticleStoreIndex,
) -> Option<group_response_framing::CompleteListGroupResponse<'a>> {
    let group_name = listgroup_explicit_group_arg(args)
        .and_then(|group| std::str::from_utf8(group).ok())
        .map(str::trim)
        .filter(|group| !group.is_empty())
        .or(current_group)
        .unwrap_or("alt.test");
    if let Some(articles) = index.article_numbers_for_group(group_name) {
        let range = listgroup_range_arg(args).and_then(listgroup_range_bounds);
        return Some(group_response_framing::write_listgroup_response(
            response, group_name, articles, range,
        ));
    }
    fixture_group_from_name(group_name.as_bytes()).map(|group| {
        group_response_framing::write_listgroup_response(
            response,
            group_name,
            group.article_numbers(),
            None,
        )
    })
}

#[doc(hidden)]
pub fn bench_format_indexed_listgroup_response(response: &mut Vec<u8>) -> usize {
    let complete = listgroup_response_for_args_with_index_into(
        response,
        b"alt.test",
        None,
        benchmark_article_store_index(),
    )
    .expect("indexed group must exist");
    complete.as_bytes().len()
}

#[doc(hidden)]
pub fn bench_format_indexed_listgroup_range_response(response: &mut Vec<u8>) -> usize {
    let complete = listgroup_response_for_args_with_index_into(
        response,
        b"alt.test 2-3",
        None,
        benchmark_article_store_index(),
    )
    .expect("indexed group must exist");
    complete.as_bytes().len()
}

mod group_response_framing {
    use std::io::Write as _;

    pub(super) struct CompleteGroupResponse<'a>(&'a [u8]);

    impl<'a> CompleteGroupResponse<'a> {
        pub(super) fn as_bytes(&self) -> &'a [u8] {
            self.0
        }
    }

    struct IncompleteListGroupResponse(usize);

    impl IncompleteListGroupResponse {
        fn write_all_article_lines_and_terminator<'a>(
            self,
            response: &'a mut Vec<u8>,
            articles: &[u64],
        ) -> CompleteListGroupResponse<'a> {
            debug_assert_eq!(self.0, response.len());
            for article in articles {
                write!(response, "{article}\r\n").expect("write to Vec cannot fail");
            }
            Self::write_terminator(response)
        }

        fn write_selected_article_lines_and_terminator<'a>(
            self,
            response: &'a mut Vec<u8>,
            articles: &[u64],
            start: u64,
            end: Option<u64>,
        ) -> CompleteListGroupResponse<'a> {
            debug_assert_eq!(self.0, response.len());
            let end = end.unwrap_or(u64::MAX);
            for article in articles {
                if *article >= start && *article <= end {
                    write!(response, "{article}\r\n").expect("write to Vec cannot fail");
                }
            }
            Self::write_terminator(response)
        }

        fn write_terminator(response: &mut Vec<u8>) -> CompleteListGroupResponse<'_> {
            response.extend_from_slice(b".\r\n");
            CompleteListGroupResponse(response.as_slice())
        }
    }

    pub(super) struct CompleteListGroupResponse<'a>(&'a [u8]);

    impl<'a> CompleteListGroupResponse<'a> {
        pub(super) fn as_bytes(&self) -> &'a [u8] {
            self.0
        }
    }

    fn write_status_line(response: &mut Vec<u8>, group_name: &str, articles: &[u64]) -> usize {
        let low = articles.first().copied().unwrap_or(0);
        let high = articles.last().copied().unwrap_or(0);
        response.clear();
        write!(
            response,
            "211 {} {} {} {}\r\n",
            articles.len(),
            low,
            high,
            group_name
        )
        .expect("write to Vec cannot fail");
        response.len()
    }

    pub(super) fn write_group_response<'a>(
        response: &'a mut Vec<u8>,
        group_name: &str,
        articles: &[u64],
    ) -> CompleteGroupResponse<'a> {
        write_status_line(response, group_name, articles);
        CompleteGroupResponse(response.as_slice())
    }

    pub(super) fn write_listgroup_response<'a>(
        response: &'a mut Vec<u8>,
        group_name: &str,
        articles: &[u64],
        range: Option<(u64, Option<u64>)>,
    ) -> CompleteListGroupResponse<'a> {
        let incomplete =
            IncompleteListGroupResponse(write_status_line(response, group_name, articles));
        match range {
            Some((start, end)) => incomplete
                .write_selected_article_lines_and_terminator(response, articles, start, end),
            None => incomplete.write_all_article_lines_and_terminator(response, articles),
        }
    }
}

fn listgroup_range_arg(args: &[u8]) -> Option<&[u8]> {
    if listgroup_explicit_group_arg(args).is_some() {
        nth_command_arg(args, 1)
    } else {
        None
    }
}

fn listgroup_range_selects_articles(range: &[u8], group: FixtureGroup) -> bool {
    let Some((start, end)) = listgroup_range_bounds(range) else {
        return false;
    };
    let high = group.article_count();
    let end = end.unwrap_or(high).min(high);
    start <= end && start <= high
}

fn listgroup_range_starts_at_second(range: &[u8]) -> bool {
    listgroup_range_bounds(range).is_some_and(|(start, _)| start == 2)
}

fn listgroup_range_bounds(range: &[u8]) -> Option<(u64, Option<u64>)> {
    let value = std::str::from_utf8(range).ok()?;
    if let Some((start, end)) = value.split_once('-') {
        let start = start.parse::<u64>().ok()?;
        let end = (!end.is_empty()).then(|| end.parse::<u64>().ok()).flatten();
        Some((start, end))
    } else {
        value.parse::<u64>().ok().map(|value| (value, Some(value)))
    }
}

fn header_query_name_from_args(args: &[u8]) -> Option<&[u8]> {
    first_command_arg(args)
}

fn hdr_field_is_supported(field: &[u8]) -> bool {
    [
        b":bytes".as_slice(),
        b":lines".as_slice(),
        b"Subject".as_slice(),
        b"From".as_slice(),
        b"Date".as_slice(),
        b"Message-ID".as_slice(),
        b"References".as_slice(),
    ]
    .iter()
    .any(|supported| field.eq_ignore_ascii_case(supported))
}

fn hdr_response_for_args(args: &[u8]) -> &'static [u8] {
    let selector = overview_selector_arg(RequestKind::Hdr, args);
    if let Some(header) = header_query_name_from_args(args) {
        if header.eq_ignore_ascii_case(b"Message-ID") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return HDR_MESSAGE_ID_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return HDR_MESSAGE_ID_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return HDR_MESSAGE_ID_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return HDR_MESSAGE_ID_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return HDR_MESSAGE_ID_3_RESPONSE;
            }
            return HDR_MESSAGE_ID_RESPONSE;
        }
        if header.eq_ignore_ascii_case(b"From") {
            return hdr_from_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b"Date") {
            return hdr_date_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b"References") {
            return hdr_references_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b":bytes") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return HDR_BYTES_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return HDR_BYTES_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return HDR_BYTES_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return HDR_BYTES_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return HDR_BYTES_3_RESPONSE;
            }
            return HDR_BYTES_RESPONSE;
        }
        if header.eq_ignore_ascii_case(b":lines") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return HDR_LINES_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return HDR_LINES_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return HDR_LINES_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return HDR_LINES_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return HDR_LINES_3_RESPONSE;
            }
            return HDR_LINES_RESPONSE;
        }
    }
    if selector.is_some_and(overview_selector_is_message_id) {
        return HDR_SUBJECT_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return HDR_SUBJECT_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return HDR_SUBJECT_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return HDR_SUBJECT_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return HDR_SUBJECT_3_RESPONSE;
    }
    HDR_RESPONSE
}

fn hdr_from_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return HDR_FROM_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return HDR_FROM_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return HDR_FROM_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return HDR_FROM_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return HDR_FROM_3_RESPONSE;
    }
    HDR_FROM_RESPONSE
}

fn hdr_date_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return HDR_DATE_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return HDR_DATE_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return HDR_DATE_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return HDR_DATE_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return HDR_DATE_3_RESPONSE;
    }
    HDR_DATE_RESPONSE
}

fn hdr_references_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return HDR_REFERENCES_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return HDR_REFERENCES_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return HDR_REFERENCES_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return HDR_REFERENCES_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return HDR_REFERENCES_3_RESPONSE;
    }
    HDR_REFERENCES_RESPONSE
}

fn xhdr_response_for_args(args: &[u8]) -> &'static [u8] {
    let selector = overview_selector_arg(RequestKind::Xhdr, args);
    if let Some(header) = header_query_name_from_args(args) {
        if header.eq_ignore_ascii_case(b"Message-ID") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return XHDR_MESSAGE_ID_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return XHDR_MESSAGE_ID_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return XHDR_MESSAGE_ID_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return XHDR_MESSAGE_ID_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return XHDR_MESSAGE_ID_3_RESPONSE;
            }
            return XHDR_MESSAGE_ID_RESPONSE;
        }
        if header.eq_ignore_ascii_case(b"From") {
            return xhdr_from_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b"Date") {
            return xhdr_date_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b"References") {
            return xhdr_references_response_for_selector(selector);
        }
        if header.eq_ignore_ascii_case(b":bytes") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return XHDR_BYTES_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return XHDR_BYTES_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return XHDR_BYTES_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return XHDR_BYTES_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return XHDR_BYTES_3_RESPONSE;
            }
            return XHDR_BYTES_RESPONSE;
        }
        if header.eq_ignore_ascii_case(b":lines") {
            if selector.is_some_and(overview_selector_is_message_id) {
                return XHDR_LINES_MESSAGE_ID_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_first_only) {
                return XHDR_LINES_1_RESPONSE;
            }
            if selector.is_some_and(overview_selector_includes_second_and_third) {
                return XHDR_LINES_2_PLUS_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_second_only) {
                return XHDR_LINES_2_RESPONSE;
            }
            if selector.is_some_and(overview_selector_selects_third_only) {
                return XHDR_LINES_3_RESPONSE;
            }
            return XHDR_LINES_RESPONSE;
        }
    }
    if selector.is_some_and(overview_selector_is_message_id) {
        return XHDR_SUBJECT_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return XHDR_SUBJECT_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return XHDR_SUBJECT_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return XHDR_SUBJECT_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return XHDR_SUBJECT_3_RESPONSE;
    }
    XHDR_RESPONSE
}

fn xhdr_from_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return XHDR_FROM_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return XHDR_FROM_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return XHDR_FROM_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return XHDR_FROM_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return XHDR_FROM_3_RESPONSE;
    }
    XHDR_FROM_RESPONSE
}

fn xhdr_date_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return XHDR_DATE_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return XHDR_DATE_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return XHDR_DATE_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return XHDR_DATE_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return XHDR_DATE_3_RESPONSE;
    }
    XHDR_DATE_RESPONSE
}

fn xhdr_references_response_for_selector(selector: Option<&[u8]>) -> &'static [u8] {
    if selector.is_some_and(overview_selector_is_message_id) {
        return XHDR_REFERENCES_MESSAGE_ID_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_first_only) {
        return XHDR_REFERENCES_1_RESPONSE;
    }
    if selector.is_some_and(overview_selector_includes_second_and_third) {
        return XHDR_REFERENCES_2_PLUS_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_second_only) {
        return XHDR_REFERENCES_2_RESPONSE;
    }
    if selector.is_some_and(overview_selector_selects_third_only) {
        return XHDR_REFERENCES_3_RESPONSE;
    }
    XHDR_REFERENCES_RESPONSE
}

fn over_response_for_args_with_index<'a>(
    response: &'a mut Vec<u8>,
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    index: &ArticleStoreIndex,
) -> Option<&'a [u8]> {
    let args = command_args(command, command_lines).unwrap_or_default();
    overview_response_for_index_into(
        response,
        b"224 Overview information follows\r\n",
        args,
        session_state,
        index,
    )
}

fn xover_response_for_args_with_index<'a>(
    response: &'a mut Vec<u8>,
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    index: &ArticleStoreIndex,
) -> Option<&'a [u8]> {
    let args = command_args(command, command_lines).unwrap_or_default();
    overview_response_for_index_into(
        response,
        b"224 Overview information follows\r\n",
        args,
        session_state,
        index,
    )
}

fn hdr_response_for_args_with_index<'a>(
    response: &'a mut Vec<u8>,
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    index: &ArticleStoreIndex,
) -> Option<&'a [u8]> {
    let args = command_args(command, command_lines).unwrap_or_default();
    header_response_for_index_into(
        response,
        b"225 headers follow\r\n",
        args,
        session_state,
        index,
        HeaderMessageIdRowKey::Zero,
    )
}

fn xhdr_response_for_args_with_index<'a>(
    response: &'a mut Vec<u8>,
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
    index: &ArticleStoreIndex,
) -> Option<&'a [u8]> {
    let args = command_args(command, command_lines).unwrap_or_default();
    header_response_for_index_into(
        response,
        b"221 headers follow\r\n",
        args,
        session_state,
        index,
        HeaderMessageIdRowKey::MessageId,
    )
}

fn overview_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    prefix: &[u8],
    args: &[u8],
    session_state: &SessionState,
    index: &ArticleStoreIndex,
) -> Option<&'a [u8]> {
    response.clear();
    response.extend_from_slice(prefix);
    let wrote_any = if args.is_empty() {
        let article = session_state
            .current_article
            .map(IndexedArticleSelector::Number)?;
        let entry = index.article_entry(article.article_number())?;
        append_overview_row_for_entry(response, article, entry);
        true
    } else if overview_selector_is_message_id(args) {
        let message_id = message_id_from_selector(args)?;
        let article =
            IndexedArticleSelector::MessageId(index.article_number_for_message_id(&message_id)?);
        let entry = index.article_entry(article.article_number())?;
        append_overview_row_for_entry(response, article, entry);
        true
    } else if let Some((start, end)) = listgroup_range_bounds(args) {
        let articles = session_state.current_group_articles(Some(index))?;
        let upper = end.unwrap_or(u64::MAX);
        let mut wrote_any = false;
        for &article_number in articles
            .iter()
            .filter(|article| **article >= start && **article <= upper)
        {
            let article = IndexedArticleSelector::Number(article_number);
            let entry = index.article_entry(article_number)?;
            append_overview_row_for_entry(response, article, entry);
            wrote_any = true;
        }
        wrote_any
    } else if let Some(article_number) = parse_article_id_arg(args) {
        if !session_state.current_group_contains(article_number, Some(index)) {
            return Some(response.as_slice());
        }
        let article = IndexedArticleSelector::Number(article_number);
        let entry = index.article_entry(article_number)?;
        append_overview_row_for_entry(response, article, entry);
        true
    } else {
        false
    };
    if !wrote_any {
        response.extend_from_slice(b".\r\n");
        return Some(response.as_slice());
    }
    response.extend_from_slice(b".\r\n");
    Some(response.as_slice())
}

fn header_response_for_index_into<'a>(
    response: &'a mut Vec<u8>,
    prefix: &[u8],
    args: &[u8],
    session_state: &SessionState,
    index: &ArticleStoreIndex,
    message_id_row_key: HeaderMessageIdRowKey,
) -> Option<&'a [u8]> {
    let header_name = header_query_name_from_args(args)?;
    response.clear();
    response.extend_from_slice(prefix);
    if command_arg_count(args) == 1 {
        let article = IndexedArticleSelector::Number(session_state.current_article?);
        let entry = index.article_entry(article.article_number())?;
        append_header_row_for_entry(response, article, entry, header_name, message_id_row_key);
    } else {
        let selector = overview_selector_arg(RequestKind::Hdr, args)?;
        if overview_selector_is_message_id(selector) {
            let message_id = message_id_from_selector(selector)?;
            let article = IndexedArticleSelector::MessageId(
                index.article_number_for_message_id(&message_id)?,
            );
            let entry = index.article_entry(article.article_number())?;
            append_header_row_for_entry(response, article, entry, header_name, message_id_row_key);
        } else if let Some((start, end)) = listgroup_range_bounds(selector) {
            let articles = session_state.current_group_articles(Some(index))?;
            let upper = end.unwrap_or(u64::MAX);
            for &article_number in articles
                .iter()
                .filter(|article| **article >= start && **article <= upper)
            {
                let article = IndexedArticleSelector::Number(article_number);
                let entry = index.article_entry(article_number)?;
                append_header_row_for_entry(
                    response,
                    article,
                    entry,
                    header_name,
                    message_id_row_key,
                );
            }
        } else if let Some(article_number) = parse_article_id_arg(selector) {
            if !session_state.current_group_contains(article_number, Some(index)) {
                return Some(response.as_slice());
            }
            let article = IndexedArticleSelector::Number(article_number);
            let entry = index.article_entry(article_number)?;
            append_header_row_for_entry(response, article, entry, header_name, message_id_row_key);
        }
    }
    response.extend_from_slice(b".\r\n");
    Some(response.as_slice())
}

#[derive(Clone, Copy)]
enum IndexedArticleSelector {
    Number(u64),
    MessageId(u64),
}

#[derive(Clone, Copy)]
enum HeaderMessageIdRowKey {
    Zero,
    MessageId,
}

impl IndexedArticleSelector {
    fn article_number(self) -> u64 {
        match self {
            Self::Number(article_number) | Self::MessageId(article_number) => article_number,
        }
    }
}

fn message_id_from_selector(selector: &[u8]) -> Option<MessageId<'static>> {
    let selector = std::str::from_utf8(selector).ok()?.trim();
    MessageId::from_str_or_wrap(selector).ok()
}

fn append_overview_row_for_entry(
    output: &mut Vec<u8>,
    selector: IndexedArticleSelector,
    entry: &ArticleStoreEntry,
) {
    match selector {
        IndexedArticleSelector::Number(article_number) => {
            write!(output, "{article_number}\t").expect("write to Vec cannot fail");
        }
        IndexedArticleSelector::MessageId(_) => output.extend_from_slice(b"0\t"),
    }
    output.extend_from_slice(&entry.subject);
    output.push(b'\t');
    output.extend_from_slice(&entry.from);
    output.push(b'\t');
    output.extend_from_slice(&entry.date);
    output.push(b'\t');
    output.extend_from_slice(entry.message_id.as_ref().as_bytes());
    output.push(b'\t');
    output.extend_from_slice(&entry.references);
    output.push(b'\t');
    write!(
        output,
        "{}\t{}\r\n",
        entry.overview_bytes, entry.overview_lines
    )
    .expect("write to Vec cannot fail");
}

fn append_header_row_for_entry(
    output: &mut Vec<u8>,
    selector: IndexedArticleSelector,
    entry: &ArticleStoreEntry,
    header_name: &[u8],
    message_id_row_key: HeaderMessageIdRowKey,
) {
    match selector {
        IndexedArticleSelector::Number(article_number) => {
            write!(output, "{article_number} ").expect("write to Vec cannot fail");
        }
        IndexedArticleSelector::MessageId(_) => match message_id_row_key {
            HeaderMessageIdRowKey::Zero => output.extend_from_slice(b"0 "),
            HeaderMessageIdRowKey::MessageId => {
                output.extend_from_slice(entry.message_id.as_ref().as_bytes());
                output.push(b' ');
            }
        },
    }
    if header_name.eq_ignore_ascii_case(b"Message-ID") {
        output.extend_from_slice(entry.message_id.as_ref().as_bytes());
    } else if header_name.eq_ignore_ascii_case(b":bytes") {
        write!(output, "{}", entry.overview_bytes).expect("write to Vec cannot fail");
    } else if header_name.eq_ignore_ascii_case(b":lines") {
        write!(output, "{}", entry.overview_lines).expect("write to Vec cannot fail");
    } else if header_name.eq_ignore_ascii_case(b"Subject") {
        output.extend_from_slice(&entry.subject);
    } else if header_name.eq_ignore_ascii_case(b"From") {
        output.extend_from_slice(&entry.from);
    } else if header_name.eq_ignore_ascii_case(b"Date") {
        output.extend_from_slice(&entry.date);
    } else if header_name.eq_ignore_ascii_case(b"References") {
        output.extend_from_slice(&entry.references);
    }
    output.extend_from_slice(b"\r\n");
}

fn article_size_for_overview(headers: &Headers<'_>, body: &[u8]) -> u64 {
    headers.as_bytes().len() as u64 + body.len() as u64 + 2
}

fn body_line_count(body: &[u8]) -> u64 {
    memchr::memchr_iter(b'\n', body).count() as u64
}

fn over_response(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
) -> &'static [u8] {
    let args = command_args(command, command_lines).unwrap_or_default();
    over_response_for_args(current_overview_args(args, session_state).unwrap_or(args))
}

fn xover_response(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
) -> &'static [u8] {
    let args = command_args(command, command_lines).unwrap_or_default();
    xover_response_for_args(current_overview_args(args, session_state).unwrap_or(args))
}

fn hdr_response(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
) -> &'static [u8] {
    let args = command_args(command, command_lines).unwrap_or_default();
    hdr_response_for_args(current_header_args(args, session_state).unwrap_or(args))
}

fn xhdr_response(
    command: &ParsedCommand,
    command_lines: Option<&CommandLineBatch>,
    session_state: &SessionState,
) -> &'static [u8] {
    let args = command_args(command, command_lines).unwrap_or_default();
    xhdr_response_for_args(current_header_args(args, session_state).unwrap_or(args))
}

fn current_overview_args(args: &[u8], session_state: &SessionState) -> Option<&'static [u8]> {
    if args.is_empty() {
        return current_article_selector_args(session_state);
    }
    None
}

fn current_header_args(args: &[u8], session_state: &SessionState) -> Option<&'static [u8]> {
    if command_arg_count(args) != 1 {
        return None;
    }
    let current = current_article_selector_args(session_state)?;
    match args {
        b"Subject" => match current {
            b"1" => Some(b"Subject 1"),
            b"2" => Some(b"Subject 2"),
            b"3" => Some(b"Subject 3"),
            _ => None,
        },
        b"From" => match current {
            b"1" => Some(b"From 1"),
            b"2" => Some(b"From 2"),
            b"3" => Some(b"From 3"),
            _ => None,
        },
        b"Date" => match current {
            b"1" => Some(b"Date 1"),
            b"2" => Some(b"Date 2"),
            b"3" => Some(b"Date 3"),
            _ => None,
        },
        b"Message-ID" => match current {
            b"1" => Some(b"Message-ID 1"),
            b"2" => Some(b"Message-ID 2"),
            b"3" => Some(b"Message-ID 3"),
            _ => None,
        },
        b"References" => match current {
            b"1" => Some(b"References 1"),
            b"2" => Some(b"References 2"),
            b"3" => Some(b"References 3"),
            _ => None,
        },
        b":bytes" => match current {
            b"1" => Some(b":bytes 1"),
            b"2" => Some(b":bytes 2"),
            b"3" => Some(b":bytes 3"),
            _ => None,
        },
        b":lines" => match current {
            b"1" => Some(b":lines 1"),
            b"2" => Some(b":lines 2"),
            b"3" => Some(b":lines 3"),
            _ => None,
        },
        _ => None,
    }
}

fn current_article_selector_args(session_state: &SessionState) -> Option<&'static [u8]> {
    match session_state.current_article {
        Some(1) => Some(b"1"),
        Some(2) => Some(b"2"),
        Some(3) => Some(b"3"),
        _ => None,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn parse_article_id_arg(args: &[u8]) -> Option<u64> {
    let arg = std::str::from_utf8(args).ok()?.trim();
    if arg.is_empty() || arg.bytes().any(|byte| !byte.is_ascii_digit()) {
        return None;
    }
    arg.parse::<u64>().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TakeThisBodyState {
    LineStart,
    LineStartDot,
    LineStartDotCr,
    Line,
    LineCr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferBodyScan {
    Complete(usize),
    Incomplete,
    Invalid,
}

fn scan_dot_terminated_body(data: &[u8], start: usize) -> TransferBodyScan {
    let Some(slice) = data.get(start..) else {
        return TransferBodyScan::Incomplete;
    };

    let mut state = TakeThisBodyState::LineStart;
    for (offset, &byte) in slice.iter().enumerate() {
        state = match (state, byte) {
            (TakeThisBodyState::LineStart, b'.') => TakeThisBodyState::LineStartDot,
            (TakeThisBodyState::LineStart, b'\r') => TakeThisBodyState::LineCr,
            (TakeThisBodyState::LineStart, b'\n') => return TransferBodyScan::Invalid,
            (TakeThisBodyState::LineStart, _) => TakeThisBodyState::Line,

            (TakeThisBodyState::LineStartDot, b'.') => TakeThisBodyState::Line,
            (TakeThisBodyState::LineStartDot, b'\r') => TakeThisBodyState::LineStartDotCr,
            (TakeThisBodyState::LineStartDot, b'\n') => return TransferBodyScan::Invalid,
            (TakeThisBodyState::LineStartDot, _) => return TransferBodyScan::Invalid,

            (TakeThisBodyState::LineStartDotCr, b'\n') => {
                return TransferBodyScan::Complete(start + offset + 1);
            }
            (TakeThisBodyState::LineStartDotCr, _) => return TransferBodyScan::Invalid,

            (TakeThisBodyState::Line, b'\r') => TakeThisBodyState::LineCr,
            (TakeThisBodyState::Line, b'\n') => return TransferBodyScan::Invalid,
            (TakeThisBodyState::Line, _) => TakeThisBodyState::Line,

            (TakeThisBodyState::LineCr, b'\n') => TakeThisBodyState::LineStart,
            (TakeThisBodyState::LineCr, _) => return TransferBodyScan::Invalid,
        };
    }

    TransferBodyScan::Incomplete
}

async fn read_dot_terminated_body<R>(reader: &mut BufReader<R>) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut state = TakeThisBodyState::LineStart;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated TAKETHIS body",
            ));
        }

        let mut consumed = 0;
        for &byte in available {
            consumed += 1;
            state = match (state, byte) {
                (TakeThisBodyState::LineStart, b'.') => TakeThisBodyState::LineStartDot,
                (TakeThisBodyState::LineStart, b'\r') => TakeThisBodyState::LineCr,
                (TakeThisBodyState::LineStart, b'\n') => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line missing CRLF terminator",
                    ));
                }
                (TakeThisBodyState::LineStart, _) => TakeThisBodyState::Line,

                (TakeThisBodyState::LineStartDot, b'\r') => TakeThisBodyState::LineStartDotCr,
                (TakeThisBodyState::LineStartDot, b'.') => TakeThisBodyState::Line,
                (TakeThisBodyState::LineStartDot, b'\n') => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line missing CRLF terminator",
                    ));
                }
                (TakeThisBodyState::LineStartDot, _) => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line must be dot-stuffed",
                    ));
                }

                (TakeThisBodyState::LineStartDotCr, b'\n') => {
                    reader.consume(consumed);
                    return Ok(());
                }
                (TakeThisBodyState::LineStartDotCr, _) => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line missing CRLF terminator",
                    ));
                }

                (TakeThisBodyState::Line, b'\r') => TakeThisBodyState::LineCr,
                (TakeThisBodyState::Line, b'\n') => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line missing CRLF terminator",
                    ));
                }
                (TakeThisBodyState::Line, _) => TakeThisBodyState::Line,

                (TakeThisBodyState::LineCr, b'\n') => TakeThisBodyState::LineStart,
                (TakeThisBodyState::LineCr, _) => {
                    reader.consume(consumed);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TAKETHIS body line missing CRLF terminator",
                    ));
                }
            };
        }
        reader.consume(consumed);
    }
}

#[cfg(test)]
pub fn generate_article(target_bytes: usize, body: &[u8]) -> Box<[u8]> {
    let mut response = Vec::with_capacity(target_bytes.max(256) + TERMINATOR.len());
    response.extend_from_slice(b"220 1 <article.1@nntpbench.local> article follows\r\n");
    response.extend_from_slice(b"Path: nntpbench.local!mock\r\n");
    response.extend_from_slice(b"From: Bench User <bench@nntpbench.local>\r\n");
    response.extend_from_slice(b"Newsgroups: alt.binaries.bench\r\n");
    response.extend_from_slice(b"Subject: nntpbench synthetic article\r\n");
    response.extend_from_slice(b"Message-ID: <article.1@nntpbench.local>\r\n");
    response.extend_from_slice(b"Date: Fri, 15 May 2026 00:00:00 +0000\r\n");
    crate::terminator::append_crlf(&mut response);
    append_repeated_payload(&mut response, body_payload(body), target_bytes);
    ensure_terminated(&mut response);
    response.into_boxed_slice()
}

#[cfg(test)]
pub fn generate_body(target_bytes: usize) -> Box<[u8]> {
    let mut response = Vec::with_capacity(target_bytes.max(128) + TERMINATOR.len());
    response.extend_from_slice(b"222 1 <article.1@nntpbench.local> body follows\r\n");
    append_repeated_payload(&mut response, BODY_LINE, target_bytes);
    ensure_terminated(&mut response);
    response.into_boxed_slice()
}

#[cfg(test)]
fn body_payload(body: &[u8]) -> &[u8] {
    let header_end = find_crlf_line_end(body, 0).unwrap_or(0);
    let payload = &body[header_end..];
    strip_dot_terminator_suffix(payload).unwrap_or(payload)
}

const BODY_LINE: &[u8] =
    b"This is synthetic NNTP article payload for throughput and latency benchmarking\r\n";

#[cfg(test)]
fn append_repeated_payload(response: &mut Vec<u8>, line: &[u8], target_bytes: usize) {
    let target_before_dot_line = target_before_dot_terminator(target_bytes);
    while response.len() + line.len() <= target_before_dot_line {
        response.extend_from_slice(line);
    }

    let remaining = target_before_dot_line.saturating_sub(response.len());
    if remaining > 0 {
        response.extend_from_slice(&line[..remaining.min(line.len())]);
    }
}

#[cfg(test)]
fn ensure_terminated(response: &mut Vec<u8>) {
    append_dot_terminator(response);
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use proptest::collection::vec;
    use proptest::prelude::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncReadExt;

    fn dangerous_takethis_body_bytes() -> impl Strategy<Value = u8> {
        prop_oneof![
            Just(b'\r'),
            Just(b'\n'),
            Just(b'.'),
            Just(b' '),
            b'0'..=b'9',
            b'a'..=b'z',
        ]
    }

    fn valid_takethis_body_bytes() -> impl Strategy<Value = u8> {
        prop_oneof![Just(b'.'), Just(b' '), b'0'..=b'9', b'a'..=b'z']
    }

    fn remove_rfc_dot_terminators(buffer: &mut [u8]) {
        while let Some(start) = buffer
            .windows(TERMINATOR.len())
            .position(|window| window == TERMINATOR)
        {
            buffer[start + 2] = b'x';
        }
    }

    fn test_args() -> ServerArgs {
        ServerArgs {
            listen: "127.0.0.1:0".parse().unwrap(),
            body_bytes: 1024,
            article_bytes: 2048,
            payload_mode: PayloadMode::Plain,
            article_dir: None,
            max_connections: 16,
            threads: 1,
            max_pipeline_depth: 8,
            backlog: 128,
            reuse_port: false,
            nodelay: true,
            socket_recv_buffer: HIGH_THROUGHPUT_SOCKET_BUFFER,
            socket_send_buffer: HIGH_THROUGHPUT_SOCKET_BUFFER,
            stats_interval_secs: 0,
            flush: false,
            pending_write_bytes: DEFAULT_PENDING_WRITE_BYTES,
            json: false,
            tls_cert: None,
            tls_key: None,
            tls_self_signed: false,
            latency_ms: 0,
            latency_jitter_ms: 0,
            max_mbps: None,
            per_conn_mbps: None,
            miss_rate: 0.0,
        }
    }

    fn test_config() -> Arc<ServerConfig> {
        Arc::new(ServerConfig::from_args(test_args()))
    }

    #[test]
    fn server_defaults_to_yenc_payload() {
        let args = ServerArgs::parse_from(["server", "--body-bytes", "4096"]);
        let config = ServerConfig::from_args(args);
        let article = Article::parse(config.body_response()).unwrap();
        assert!(article.body.unwrap().starts_with(b"=ybegin "));
    }

    fn decode_yenc_response(response: &[u8]) -> Vec<u8> {
        let directory = unique_temp_dir("yenc-roundtrip");
        let path = yenc::DecodeOptions::new(&directory)
            .decode_stream(response)
            .expect("generated yEnc must pass size and checksum validation");
        let decoded = fs::read(path).unwrap();
        fs::remove_dir_all(directory).unwrap();
        decoded
    }

    #[test]
    fn yenc_payload_roundtrips_empty_small_and_large_bodies() {
        for size in [0, 1, 127, 128, 4096, 768 * 1024] {
            let mut args = test_args();
            args.payload_mode = PayloadMode::Yenc;
            args.body_bytes = size;
            args.article_bytes = size;
            let config = ServerConfig::from_args(args);
            let body = decode_yenc_response(config.body_response());
            let article = decode_yenc_response(config.article_response());
            assert_eq!(body.len(), size);
            assert_eq!(article, body);
            Article::parse(config.body_response()).unwrap();
            Article::parse(config.article_response()).unwrap();
            if size >= 4096 {
                assert!(body.iter().any(|byte| *byte < 32));
                assert!(body.iter().any(|byte| *byte > 127));
            }
        }
    }

    #[test]
    fn explicit_plain_payload_preserves_existing_wire_responses() {
        let args = ServerArgs::parse_from(["server", "--payload-mode", "plain"]);
        let config = ServerConfig::from_args(args);
        assert_eq!(config.payload_mode, PayloadMode::Plain);
        assert_eq!(
            config.body_response(),
            build_generated_response(BODY_RESPONSE_PREFIX, config.body_bytes).as_ref()
        );
        assert_eq!(
            config.article_response(),
            build_generated_response(ARTICLE_RESPONSE_PREFIX, config.article_bytes).as_ref()
        );
    }

    #[test]
    fn yenc_selector_builders_preserve_payload_and_response_identity() {
        let mut args = test_args();
        args.payload_mode = PayloadMode::Yenc;
        let config = ServerConfig::from_args(args);
        let message_id = MessageId::from_borrowed("<encoded@test>").unwrap();
        let mut buffer = Vec::new();
        let expected_article = decode_yenc_response(config.article_response());
        let expected_body = decode_yenc_response(config.body_response());
        for response in [
            build_selected_article_response_into(&mut buffer, 2, &config).to_vec(),
            build_message_id_article_response_into(&mut buffer, &message_id, &config).to_vec(),
        ] {
            assert_eq!(decode_yenc_response(&response), expected_article);
            Article::parse(&response).unwrap();
        }
        for response in [
            build_selected_body_response_into(&mut buffer, 2, &config).to_vec(),
            build_message_id_body_response_into(&mut buffer, &message_id, &config).to_vec(),
        ] {
            assert_eq!(decode_yenc_response(&response), expected_body);
            Article::parse(&response).unwrap();
        }
    }

    #[tokio::test]
    async fn yenc_batched_and_selected_tcp_responses_match_prebuilt_payloads() {
        let mut args = test_args();
        args.payload_mode = PayloadMode::Yenc;
        let config = Arc::new(ServerConfig::from_args(args));
        let first = MessageId::from_borrowed("<first@test>").unwrap();
        let second = MessageId::from_borrowed("<second@test>").unwrap();
        let mut response = Vec::new();
        let mut expected = GREETING.to_vec();
        for message_id in [&first, &second] {
            expected.extend_from_slice(build_message_id_article_response_into(
                &mut response,
                message_id,
                &config,
            ));
        }
        expected.extend_from_slice(build_message_id_body_response_into(
            &mut response,
            &first,
            &config,
        ));
        expected.extend_from_slice(QUIT_RESPONSE);
        let (output, _) = run_session_with_input(
            config,
            b"ARTICLE <first@test>\r\nARTICLE <second@test>\r\nBODY <first@test>\r\nQUIT\r\n",
        )
        .await;
        assert_eq!(output, expected);
    }

    #[test]
    fn yenc_vectored_article_and_pooled_body_paths_do_not_allocate() {
        let mut args = test_args();
        args.payload_mode = PayloadMode::Yenc;
        args.body_bytes = 768 * 1024;
        args.article_bytes = 768 * 1024;
        let config = ServerConfig::from_args(args);
        let message_id = MessageId::from_borrowed("<allocation@test>").unwrap();
        let mut response = config.generated_response_buffer_pool.acquire();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);
        let mut sink = tokio::io::sink();
        let mut stats = SessionStats::default();
        assert_no_allocations("prepared yEnc responses", || {
            poll_to_completion(write_message_id_article_response(
                &mut sink,
                &NoopCork,
                &mut pending,
                &mut response,
                &message_id,
                &config,
                &mut stats,
            ))
            .unwrap();
            build_message_id_body_response_into(&mut response, &message_id, &config);
        });
    }

    fn assert_date_response(response: &[u8]) {
        assert_eq!(response.len(), 20);
        assert!(response.starts_with(b"111 "));
        assert!(response.ends_with(b"\r\n"));
        assert!(response[4..18].iter().all(u8::is_ascii_digit));
    }

    fn assert_current_date_response(response: &[u8], before: [u8; 20], after: [u8; 20]) {
        assert_date_response(response);
        assert!(
            response[4..12] == before[4..12] || response[4..12] == after[4..12],
            "DATE response should use current UTC day, got {:?}, before {:?}, after {:?}",
            String::from_utf8_lossy(response),
            String::from_utf8_lossy(&before),
            String::from_utf8_lossy(&after)
        );
    }

    struct AllocationCountGuard;

    impl AllocationCountGuard {
        fn start() -> Self {
            COUNT_TEST_ALLOCATIONS.with(|enabled| enabled.set(false));
            TEST_ALLOCATIONS.store(0, Ordering::Relaxed);
            COUNT_TEST_ALLOCATIONS.with(|enabled| enabled.set(true));
            Self
        }

        fn finish(self, label: &str) {
            COUNT_TEST_ALLOCATIONS.with(|enabled| enabled.set(false));
            let allocations = TEST_ALLOCATIONS.load(Ordering::Relaxed);
            assert_eq!(allocations, 0, "{label} allocated {allocations} times");
        }
    }

    impl Drop for AllocationCountGuard {
        fn drop(&mut self) {
            COUNT_TEST_ALLOCATIONS.with(|enabled| enabled.set(false));
        }
    }

    fn assert_no_allocations(label: &str, run: impl FnOnce()) {
        let guard = AllocationCountGuard::start();
        run();
        guard.finish(label);
    }

    fn poll_to_completion<F>(future: F) -> F::Output
    where
        F: std::future::Future,
    {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }

        unsafe fn wake(_: *const ()) {}

        unsafe fn wake_by_ref(_: *const ()) {}

        unsafe fn drop(_: *const ()) {}

        fn raw_waker() -> RawWaker {
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
            RawWaker::new(std::ptr::null(), &VTABLE)
        }

        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => continue,
            }
        }
    }

    struct FixedWrite<const N: usize> {
        data: [u8; N],
        len: usize,
    }

    impl<const N: usize> FixedWrite<N> {
        const fn new() -> Self {
            Self {
                data: [0; N],
                len: 0,
            }
        }

        fn clear(&mut self) {
            self.len = 0;
        }

        fn as_slice(&self) -> &[u8] {
            &self.data[..self.len]
        }
    }

    impl<const N: usize> Write for FixedWrite<N> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.len + buf.len() > self.data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "fixed test sink overflow",
                ));
            }
            let end = self.len + buf.len();
            self.data[self.len..end].copy_from_slice(buf);
            self.len = end;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_fetch_args() -> FetchArgs {
        FetchArgs {
            connect: "127.0.0.1:1199".parse().unwrap(),
            request: Some(FetchRequestKind::Article),
            message_id: Some("bench@test".to_string()),
            article_body: None,
            article_file: None,
            capability: None,
            session: None,
            auth_value: None,
            header: None,
            group: None,
            wildmat: None,
            date: None,
            time: None,
            gmt: true,
            selector: None,
            threads: 1,
            read_buffer_bytes: CLIENT_READER_CAPACITY,
            max_response_bytes: DEFAULT_MAX_LOAD_RESPONSE_BYTES,
            pipeline_depth: 64,
            ports: Vec::new(),
            segments: None,
            requests: 0,
            transfer_bytes: 0,
            duration_secs: 0,
            setup_timeout_secs: 30,
            drain_timeout_secs: 5,
            offered_rate: None,
            latency_range_ms: DEFAULT_LATENCY_RANGE_MS,
            latency_precision_us: DEFAULT_LATENCY_PRECISION_US,
            connections: 1,
            client_offset: 0,
            total_clients: 0,
            command_mix: ClientCommandMix::Alternate,
            start_id: 1,
            workload_policy: LoadWorkloadPolicy::Disjoint,
            verification_policy: LoadVerificationPolicy::None,
            csv: false,
            json: false,
            stats_interval_secs: 1,
            nodelay: true,
            socket_recv_buffer: HIGH_THROUGHPUT_SOCKET_BUFFER,
            socket_send_buffer: HIGH_THROUGHPUT_SOCKET_BUFFER,
            tls: false,
            tls_insecure: false,
            tls_ca: None,
            tls_server_name: None,
        }
    }

    #[test]
    fn fetch_args_reject_conflicting_and_invalid_new_surfaces() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Date);
        args.capability = Some("READER".to_string());
        assert!(matches!(
            validate_fetch_args(&args),
            Err(ClientError::ConflictingArguments)
        ));

        args.capability = None;
        args.article_file = Some(PathBuf::from("article.txt"));
        assert!(matches!(
            validate_fetch_args(&args),
            Err(ClientError::ConflictingArguments)
        ));

        args.request = Some(FetchRequestKind::Post);
        args.article_body = Some("body".to_string());
        assert!(matches!(
            validate_fetch_args(&args),
            Err(ClientError::ConflictingArguments)
        ));

        args.article_body = None;
        args.article_file = None;
        args.request = Some(FetchRequestKind::Capabilities);
        args.capability = Some("NO_UNDER".to_string());
        assert!(matches!(
            validate_fetch_args(&args),
            Err(ClientError::InvalidCapabilityKeyword)
        ));
        args.capability = Some("READER".to_string());
        assert!(validate_fetch_args(&args).is_ok());

        args.request = Some(FetchRequestKind::Capabilities);
        args.session = Some(PathBuf::from("session.txt"));
        assert!(matches!(
            validate_fetch_args(&args),
            Err(ClientError::ConflictingArguments)
        ));
    }

    #[tokio::test]
    async fn run_fetch_rejects_new_arguments_before_connecting() {
        let mut args = test_fetch_args();
        args.request = None;
        args.capability = Some("READER".to_string());
        args.connect = "127.0.0.1:1".parse().unwrap();
        let err = run_fetch(args).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("conflicting arguments"));

        let mut args = test_fetch_args();
        args.request = None;
        args.article_body = Some("body".to_string());
        args.connect = "127.0.0.1:1".parse().unwrap();
        let err = run_fetch(args).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("conflicting arguments"));
    }

    #[test]
    fn session_script_accepts_reader_commands_and_rejects_disabled_flows() {
        let script = "\n# comment\nGROUP alt.test\nARTICLE 1\nCAPABILITIES READER\nAUTHINFO USER name\nQUIT\n";
        let commands = parse_session_script(script).unwrap();
        assert_eq!(commands.len(), 5);
        assert!(matches!(
            &commands[2],
            SessionCommand::Execute(Request::Capabilities { keyword: Some(keyword) })
                if keyword == "READER"
        ));

        assert!(matches!(
            parse_session_script("STARTTLS\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        assert!(matches!(
            parse_session_script("AUTHINFO SASL PLAIN\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        assert!(matches!(
            parse_session_script("MODE STREAM\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        assert!(matches!(
            parse_session_script("POST-ARTICLE\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        assert!(matches!(
            parse_session_script("POST\nDATE\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        assert!(matches!(
            parse_session_script("IHAVE <article@test>\nDATE\n"),
            Err(ClientError::InvalidSession { line: 1 })
        ));
        let auth = parse_session_script("AUTHINFO PASS a  b\n").unwrap();
        let SessionCommand::Execute(request) = &auth[0] else {
            panic!("expected an AUTHINFO request");
        };
        let mut wire = Vec::new();
        request.write_wire_to(&mut wire);
        assert_eq!(wire, b"AUTHINFO PASS a  b\r\n");
        assert!(matches!(
            parse_session_script("# only a comment\n"),
            Err(ClientError::InvalidSession { line: 0 })
        ));

        let request = Request::capabilities_keyword("READER").unwrap();
        let mut wire = Vec::new();
        request.write_wire_to(&mut wire);
        assert_eq!(wire, b"CAPABILITIES READER\r\n");
        assert!(Request::capabilities_keyword("A").is_err());
    }

    #[tokio::test]
    async fn scripted_session_runs_group_and_article_on_one_connection() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            serve_session(stream, peer, test_config(), stats).await
        });
        let path = std::env::temp_dir().join(format!(
            "nntpbench-session-{}-{}.txt",
            std::process::id(),
            addr.port()
        ));
        std::fs::write(&path, "GROUP alt.test\nARTICLE 1\nQUIT\n").unwrap();
        let mut args = test_fetch_args();
        args.connect = addr;
        args.request = None;
        args.message_id = None;
        args.session = Some(path.clone());
        let output = scripted_session_response(&args).await.unwrap();
        std::fs::remove_file(&path).ok();
        assert!(
            output
                .windows(GROUP_RESPONSE.len())
                .any(|window| window == GROUP_RESPONSE)
        );
        assert!(
            output
                .windows(b"220 ".len())
                .any(|window| window == b"220 ")
        );
        assert!(output.ends_with(QUIT_RESPONSE));
        server.await.unwrap().unwrap();
    }

    struct LoadProbeReader {
        data: Vec<u8>,
        offset: usize,
        max_requested: usize,
    }

    impl LoadProbeReader {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                offset: 0,
                max_requested: 0,
            }
        }
    }

    impl AsyncRead for LoadProbeReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.max_requested = self.max_requested.max(buffer.remaining());
            let available = self.data.len() - self.offset;
            let copied = available.min(buffer.remaining());
            if copied != 0 {
                let end = self.offset + copied;
                buffer.put_slice(&self.data[self.offset..end]);
                self.offset = end;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_cpu_ticks_include_user_and_system_time_only() {
        let stat = "123 (client ) with spaces) R 1 2 3 4 5 6 7 8 9 10 123 456 999 888";
        assert_eq!(parse_process_cpu_ticks(stat), Some(579));
        assert_eq!(parse_process_cpu_ticks("123 (client) R 1"), None);
        assert_eq!(parse_process_cpu_ticks("missing command suffix"), None);
        assert_eq!(
            parse_process_cpu_ticks(
                "123 (client) R 1 2 3 4 5 6 7 8 9 10 18446744073709551615 1 0 0"
            ),
            None
        );
    }

    #[test]
    fn load_manifest_names_wire_bytes_and_reproduction_fields() {
        let config = LoadConfig::from_args(test_fetch_args()).unwrap();
        let manifest = render_load_manifest(
            &config,
            Stats::new().snapshot(),
            &LoadSessionOutcome::default(),
            Duration::from_secs(7),
            0.25,
            1234,
        );

        assert!(manifest.starts_with("{\"schema_version\":1"));
        assert!(manifest.contains("\"tool\":\"nntpbench\""));
        assert!(manifest.contains("\"byte_counter\":\"client response wire-frame bytes\""));
        assert!(manifest.contains("\"response_wire_bytes\":0"));
        assert!(manifest.contains("\"connections\":1"));
        assert!(manifest.contains("\"pipeline_depth\":64"));
        assert!(manifest.contains("\"workload_identity\":\"md5:"));
        assert!(manifest.contains("\"measurement_secs\":0.000"));
        assert!(manifest.contains("\"cpu_seconds\":0.250000000"));
        assert!(manifest.contains("\"rss_kib\":1234"));
        let parsed: serde_json::Value =
            serde_json::from_str(&manifest).expect("load manifest must be valid JSON");
        assert_eq!(parsed["workload_identity"], workload_identity(&config));
    }

    #[test]
    fn server_manifest_records_limits_results_and_process_cost() {
        let config = ServerConfig::from_args(test_args());
        let stats = Stats::new();
        stats.accepted_connections.store(3, Ordering::Relaxed);
        stats.refused_connections.store(2, Ordering::Relaxed);
        stats.commands.store(11, Ordering::Relaxed);
        stats.bytes_sent.store(4096, Ordering::Relaxed);

        let manifest =
            render_server_manifest(&config, stats.snapshot(), Duration::from_secs(7), 0.5, 2048);

        assert!(manifest.starts_with("{\"schema_version\":1"));
        assert!(manifest.contains("\"mode\":\"server\""));
        assert!(manifest.contains("\"listen\":\"127.0.0.1:0\""));
        assert!(manifest.contains("\"article_bytes\":2048"));
        assert!(manifest.contains("\"max_connections\":16"));
        assert!(manifest.contains("\"max_pipeline_depth\":8"));
        assert!(manifest.contains("\"accepted_connections\":3"));
        assert!(manifest.contains("\"refused_connections\":2"));
        assert!(manifest.contains("\"commands\":11"));
        assert!(manifest.contains("\"wire_bytes_sent\":4096"));
        assert!(manifest.contains(
            "\"wire_bytes_includes\":\"greeting, status line, headers, body, and terminator\""
        ));
        assert!(manifest.contains("\"cpu_seconds\":0.500000000"));
        assert!(manifest.contains("\"rss_kib\":2048"));
        serde_json::from_str::<serde_json::Value>(&manifest)
            .expect("server manifest must be valid JSON");
    }

    #[test]
    fn server_config_records_the_bound_listener_address() {
        let bound = "127.0.0.1:18119".parse().unwrap();
        let config = ServerConfig::from_bound_args(test_args(), bound);

        assert_eq!(config.listen, bound);
    }

    #[test]
    fn server_json_flag_is_explicit_and_defaults_off() {
        let default = ServerArgs::try_parse_from(["nntpbench"]).unwrap();
        let enabled = ServerArgs::try_parse_from(["nntpbench", "--json"]).unwrap();

        assert!(!default.json);
        assert!(enabled.json);
    }

    #[test]
    fn server_and_fetch_args_parse_tls_and_wan_flags() {
        let default_server = ServerArgs::try_parse_from(["server"]).unwrap();
        assert!(!default_server.tls_self_signed);
        assert_eq!(default_server.latency_ms, 0);
        assert_eq!(default_server.latency_jitter_ms, 0);
        assert_eq!(default_server.max_mbps, None);
        assert_eq!(default_server.per_conn_mbps, None);
        assert_eq!(default_server.miss_rate, 0.0);

        let custom_server = ServerArgs::try_parse_from([
            "server",
            "--tls-self-signed",
            "--latency-ms",
            "130",
            "--latency-jitter-ms",
            "15",
            "--max-mbps",
            "1000",
            "--per-conn-mbps",
            "250",
            "--miss-rate",
            "0.05",
        ])
        .unwrap();
        assert!(custom_server.tls_self_signed);
        assert_eq!(custom_server.latency_ms, 130);
        assert_eq!(custom_server.latency_jitter_ms, 15);
        assert_eq!(custom_server.max_mbps, Some(1000.0));
        assert_eq!(custom_server.per_conn_mbps, Some(250.0));
        assert_eq!(custom_server.miss_rate, 0.05);

        let config = ServerConfig::try_from_args(custom_server).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&render_server_manifest(
            &config,
            Stats::new().snapshot(),
            Duration::from_secs(1),
            0.1,
            1024,
        ))
        .unwrap();
        assert_eq!(manifest["config"]["tls"], true);
        assert_eq!(manifest["config"]["latency_ms"], 130);
        assert_eq!(manifest["config"]["latency_jitter_ms"], 15);
        assert_eq!(manifest["config"]["max_mbps"], 1000.0);
        assert_eq!(manifest["config"]["per_conn_mbps"], 250.0);
        assert_eq!(manifest["config"]["miss_rate"], 0.05);

        let fetch = FetchArgs::try_parse_from([
            "client",
            "--tls",
            "--tls-insecure",
            "--tls-server-name",
            "news.example.test",
        ])
        .unwrap();
        assert!(fetch.tls);
        assert!(fetch.tls_insecure);
        assert_eq!(fetch.tls_server_name.as_deref(), Some("news.example.test"));
        let load_config = LoadConfig::from_args(fetch).unwrap();
        let load_manifest: serde_json::Value = serde_json::from_str(&render_load_manifest(
            &load_config,
            Stats::new().snapshot(),
            &LoadSessionOutcome::default(),
            Duration::from_secs(1),
            0.1,
            1024,
        ))
        .unwrap();
        assert_eq!(load_manifest["workload"]["tls"], true);
    }

    #[test]
    fn workload_identity_matches_direct_and_proxy_endpoints_but_changes_with_input() {
        let direct = LoadConfig::from_args(test_fetch_args()).unwrap();
        let mut proxy_args = test_fetch_args();
        proxy_args.connect = "127.0.0.1:8119".parse().unwrap();
        let proxy = LoadConfig::from_args(proxy_args.clone()).unwrap();

        assert_eq!(workload_identity(&direct), workload_identity(&proxy));

        proxy_args.pipeline_depth += 1;
        let changed = LoadConfig::from_args(proxy_args).unwrap();
        assert_ne!(workload_identity(&direct), workload_identity(&changed));

        let mut scheduled_args = test_fetch_args();
        scheduled_args.offered_rate = Some(0.0);
        let scheduled = LoadConfig::from_args(scheduled_args).unwrap();
        assert_ne!(workload_identity(&direct), workload_identity(&scheduled));
    }

    #[test]
    fn workload_identity_covers_segment_sizes_and_message_ids_but_not_endpoint() {
        let segments =
            write_temp_segments("workload-identity", "1024\tfirst@test\n2048\tsecond@test\n");
        let mut direct_args = test_fetch_args();
        direct_args.segments = Some(segments.clone());
        let direct = LoadConfig::from_args(direct_args.clone()).unwrap();
        direct_args.connect = "127.0.0.1:8119".parse().unwrap();
        let proxy = LoadConfig::from_args(direct_args).unwrap();
        fs::remove_file(segments).unwrap();

        let changed_segments = write_temp_segments(
            "workload-identity-changed",
            "1024\tfirst@test\n4096\tsecond@test\n",
        );
        let mut changed_args = test_fetch_args();
        changed_args.segments = Some(changed_segments.clone());
        let changed = LoadConfig::from_args(changed_args).unwrap();
        fs::remove_file(changed_segments).unwrap();

        assert_eq!(workload_identity(&direct), workload_identity(&proxy));
        assert_ne!(workload_identity(&direct), workload_identity(&changed));
    }

    #[test]
    fn load_config_rejects_csv_and_json_together() {
        let mut args = test_fetch_args();
        args.csv = true;
        args.json = true;

        let error = LoadConfig::from_args(args).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    async fn assert_read_request(stream: &mut TcpStream, expected: &[u8]) {
        let mut request = vec![0_u8; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
    }

    async fn expect_negotiated_request(
        stream: &mut TcpStream,
        expected_request: &[u8],
        response: &[u8],
    ) {
        assert_read_request(stream, b"CAPABILITIES\r\n").await;
        stream
            .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nOVER\r\nSTARTTLS\r\n.\r\n")
            .await
            .unwrap();
        assert_read_request(stream, expected_request).await;
        stream.write_all(response).await.unwrap();
    }

    fn write_temp_segments(name: &str, contents: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "nntpbench-{name}-{}-{}.segments",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        path.push(unique);
        fs::write(&path, contents).unwrap();
        path
    }

    fn unique_temp_dir(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "nntpbench-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        path.push(unique);
        fs::create_dir_all(&path).unwrap();
        path
    }

    async fn run_session_with_input(
        config: Arc<ServerConfig>,
        input: &[u8],
    ) -> (Vec<u8>, Arc<Stats>) {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());

        let server = tokio::spawn({
            let config = config.clone();
            let stats = stats.clone();
            async move {
                let (stream, peer_addr) = listener.accept().await.unwrap();
                serve_session(stream, peer_addr, config, stats)
                    .await
                    .unwrap();
            }
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();

        let mut output = Vec::new();
        client.read_to_end(&mut output).await.unwrap();
        server.await.unwrap();

        (output, stats)
    }

    mod rfc_compliance {
        use super::*;

        fn without_greeting(output: &[u8]) -> &[u8] {
            assert!(
                output.starts_with(GREETING),
                "server output did not start with RFC 3977 section 5.1 greeting: {:?}",
                String::from_utf8_lossy(output)
            );
            &output[GREETING.len()..]
        }

        fn assert_single_response(input: &[u8], expected: &[u8], output: &[u8], rfc: &str) {
            assert_eq!(
                without_greeting(output),
                expected,
                "{rfc}: input {:?} should produce {:?}, got {:?}",
                String::from_utf8_lossy(input),
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(without_greeting(output))
            );
        }

        async fn run_session_with_input_allowing_server_error(
            config: Arc<ServerConfig>,
            input: &[u8],
        ) -> (Vec<u8>, Option<String>) {
            let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128, false).unwrap();
            let addr = listener.local_addr().unwrap();
            let stats = Arc::new(Stats::new());

            let server = tokio::spawn({
                let stats = stats.clone();
                async move {
                    let (stream, peer_addr) = listener.accept().await.unwrap();
                    serve_session(stream, peer_addr, config, stats).await
                }
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(input).await.unwrap();
            client.shutdown().await.unwrap();

            let mut output = Vec::new();
            client.read_to_end(&mut output).await.unwrap();
            let error = match server.await {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error.to_string()),
                Err(error) => Some(error.to_string()),
            };

            (output, error)
        }

        fn assert_red_invalid_values(cases: &[(&str, &str, bool)]) {
            let failures = cases
                .iter()
                .filter_map(|(name, _, is_invalid)| (!is_invalid).then_some(*name))
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "expected RFC-invalid values to be rejected; passed unexpectedly: {failures:?}\n{}",
                cases
                    .iter()
                    .map(|(name, reference, _)| format!("{name}: {reference}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }

        fn assert_red_request_line_unknown_cases(cases: &[(&str, &'static [u8], &str)]) {
            let failures = cases
                .iter()
                .filter_map(|(name, input, _)| {
                    (RequestLine::parse(input).kind() != RequestKind::Unknown).then_some(*name)
                })
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "expected request-line parser to reject cases; passed unexpectedly: {failures:?}\n{}",
                cases
                    .iter()
                    .map(|(name, input, reference)| {
                        format!("{name}: {:?} {reference}", String::from_utf8_lossy(input))
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }

        fn assert_red_request_line_known_cases(cases: &[(&str, &'static [u8], RequestKind, &str)]) {
            let failures = cases
                .iter()
                .filter_map(|(name, input, expected, reference)| {
                    let actual = RequestLine::parse(input).kind();
                    (actual != *expected).then(|| {
                        format!("{name}: expected {expected:?}, got {actual:?} ({reference})")
                    })
                })
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "expected request-line parser to accept RFC-valid cases:\n{}",
                failures.join("\n")
            );
        }

        struct ServerResponseCase {
            name: &'static str,
            reference: &'static str,
            input: &'static [u8],
            expected: &'static [u8],
        }

        async fn assert_red_server_response_cases(cases: &[ServerResponseCase]) {
            assert_red_server_response_cases_with_config(test_config(), cases).await;
        }

        async fn assert_red_server_response_cases_with_config(
            config: Arc<ServerConfig>,
            cases: &[ServerResponseCase],
        ) {
            let mut failures = Vec::new();
            for case in cases {
                let (output, _) = run_session_with_input(config.clone(), case.input).await;
                let actual = without_greeting(&output);
                if actual != case.expected {
                    failures.push(format!(
                        "{}: expected {:?}, got {:?} ({})",
                        case.name,
                        String::from_utf8_lossy(case.expected),
                        String::from_utf8_lossy(actual),
                        case.reference
                    ));
                }
            }

            assert!(
                failures.is_empty(),
                "server response RFC audit cases passed unexpectedly:\n{}",
                failures.join("\n")
            );
        }

        async fn assert_red_server_response_tail_cases(cases: &[ServerResponseCase]) {
            let mut failures = Vec::new();
            for case in cases {
                let (output, _) = run_session_with_input(test_config(), case.input).await;
                let actual = without_greeting(&output);
                if !actual.ends_with(case.expected) {
                    failures.push(format!(
                        "{}: expected tail {:?}, got {:?} ({})",
                        case.name,
                        String::from_utf8_lossy(case.expected),
                        String::from_utf8_lossy(actual),
                        case.reference
                    ));
                }
            }

            assert!(
                failures.is_empty(),
                "server response RFC audit tail cases failed:\n{}",
                failures.join("\n")
            );
        }

        struct ResponseFrameCase {
            name: &'static str,
            reference: &'static str,
            kind: RequestKind,
            frame: &'static [u8],
        }

        struct ResponseFrameConsumedCase {
            name: &'static str,
            reference: &'static str,
            kind: RequestKind,
            frame: &'static [u8],
            expected_consumed: usize,
            expected_status: u16,
        }

        fn assert_red_response_frame_invalid_cases(cases: &[ResponseFrameCase]) {
            let failures = cases
                .iter()
                .filter(|case| {
                    protocol::ResponseFrame::parse(case.kind, case.frame)
                        != protocol::ResponseFrameParse::Invalid
                })
                .map(|case| format!("{}: {}", case.name, case.reference))
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "expected response frames to be invalid; passed unexpectedly:\n{}",
                failures.join("\n")
            );
        }

        fn assert_red_response_frame_valid_cases(cases: &[ResponseFrameCase]) {
            let failures = cases
                .iter()
                .filter(|case| {
                    !matches!(
                        protocol::ResponseFrame::parse(case.kind, case.frame),
                        protocol::ResponseFrameParse::Complete(_)
                    )
                })
                .map(|case| format!("{}: {}", case.name, case.reference))
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "expected response frames to be valid; rejected unexpectedly:\n{}",
                failures.join("\n")
            );
        }

        fn assert_red_response_frame_consumed_cases(cases: &[ResponseFrameConsumedCase]) {
            let failures = cases
                .iter()
                .filter_map(
                    |case| match protocol::ResponseFrame::parse(case.kind, case.frame) {
                        protocol::ResponseFrameParse::Complete(response)
                            if response.status().as_u16() == case.expected_status
                                && response.consumed() == case.expected_consumed =>
                        {
                            None
                        }
                        other => Some(format!(
                            "{}: expected status {} consumed {}, got {:?} ({})",
                            case.name,
                            case.expected_status,
                            case.expected_consumed,
                            other,
                            case.reference
                        )),
                    },
                )
                .collect::<Vec<_>>();

            assert!(
                failures.is_empty(),
                "response frame consumed-byte RFC audit failed:\n{}",
                failures.join("\n")
            );
        }

        #[test]
        fn rfc3977_compliance_article_parser_unstuffs_dot_prefixed_body_lines() {
            // RFC 3977 section 3.1.1 requires clients to remove one leading dot
            // from dot-stuffed data lines in multi-line data blocks:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
            for (name, input, expected) in [
                (
                    "BODY first line",
                    b"222 1 <dot@test>\r\n..starts-with-dot\r\n.\r\n".as_slice(),
                    b".starts-with-dot\r\n".as_slice(),
                ),
                (
                    "BODY later line",
                    b"222 1 <dot@test>\r\nplain\r\n..middle-dot\r\n..more\r\n.\r\n".as_slice(),
                    b"plain\r\n.middle-dot\r\n.more\r\n".as_slice(),
                ),
                (
                    "ARTICLE body lines",
                    b"220 1 <dot@test>\r\nSubject: dots\r\n\r\n..article-dot\r\nplain\r\n..more\r\n.\r\n"
                        .as_slice(),
                    b".article-dot\r\nplain\r\n.more\r\n".as_slice(),
                ),
            ] {
                let article = Article::parse(input).unwrap();
                assert_eq!(
                    article.body.as_deref(),
                    Some(expected),
                    "{name}: RFC 3977 body lines should be dot-unstuffed"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_unstuffed_dot_prefixed_body_lines() {
            // RFC 3977 section 3.1.1 requires any data line beginning with "."
            // inside a multi-line data block to be dot-stuffed; a line containing
            // only "." is the terminator, not content:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
            for (name, input) in [
                (
                    "BODY first content line",
                    b"222 1 <dot@test>\r\n.starts-with-dot\r\n.\r\n".as_slice(),
                ),
                (
                    "BODY later content line",
                    b"222 1 <dot@test>\r\nplain\r\n.more\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE body content line",
                    b"220 1 <dot@test>\r\nSubject: dots\r\n\r\n.more\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    matches!(Article::parse(input), Err(ArticleParseError::InvalidBody)),
                    "{name}: RFC 3977 article data must reject unstuffed dot-prefixed body lines"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_bare_lf_or_cr_in_body_lines() {
            // RFC 3977 section 3.1.1 defines each multi-line data block line as
            // B-CHAR *B-CHAR CRLF, and section 9.7 excludes CR and LF from B-CHAR:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
            // https://www.rfc-editor.org/rfc/rfc3977#section-9.7
            for (name, input) in [
                (
                    "BODY bare LF before valid terminator",
                    b"222 1 <body@test>\r\nfirst\nsecond\r\n.\r\n".as_slice(),
                ),
                (
                    "BODY bare CR before valid terminator",
                    b"222 1 <body@test>\r\nfirst\rsecond\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE body bare LF before valid terminator",
                    b"220 1 <body@test>\r\nSubject: body\r\n\r\nfirst\nsecond\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE body malformed CR before valid terminator",
                    b"220 1 <body@test>\r\nSubject: body\r\n\r\nfirst\r second\r\n.\r\n".as_slice(),
                ),
            ] {
                assert_eq!(
                    Article::parse(input),
                    Err(ArticleParseError::InvalidBody),
                    "{name}: RFC 3977 body lines must be CRLF-terminated"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_invalid_success_line_arguments() {
            // RFC 3977 sections 6.2.1 through 6.2.4 define successful
            // ARTICLE/HEAD/BODY/STAT responses as status, article number,
            // and message-id, with response arguments separated by single spaces:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1
            for (name, input) in [
                (
                    "ARTICLE missing article number",
                    b"220 <missing-number@test>\r\nSubject: bad\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "HEAD non-numeric article number",
                    b"221 abc <bad-number@test>\r\nSubject: bad\r\n.\r\n".as_slice(),
                ),
                (
                    "BODY overflowing article number",
                    b"222 999999999999999999999999 <overflow@test>\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE article number over RFC maximum",
                    b"220 2147483648 <over-max@test>\r\nSubject: bad\r\n\r\nbody\r\n.\r\n"
                        .as_slice(),
                ),
                (
                    "ARTICLE overlong leading-zero article number",
                    b"220 00000000000000001 <overlong-leading-zero@test>\r\nSubject: bad\r\n\r\nbody\r\n.\r\n"
                        .as_slice(),
                ),
                (
                    "BODY overlong zero article number",
                    b"222 00000000000000000 <overlong-zero@test>\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "STAT message-id not separated from text",
                    b"223 1 <bad-space@test>extra\r\n".as_slice(),
                ),
                (
                    "HEAD NUL trailing response text",
                    b"221 1 <bad-trailing@test> bad\0text\r\nSubject: bad\r\n.\r\n".as_slice(),
                ),
                (
                    "BODY non-UTF-8 trailing response text",
                    b"222 1 <bad-trailing@test> bad caf\xe9\r\nbody\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    Article::parse(input).is_err(),
                    "{name}: RFC 3977 article-family success line should reject invalid arguments"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_accepts_rfc_max_article_number() {
            // RFC 3977 section 6.1 caps article numbers at 2,147,483,647
            // while permitting leading zeroes up to 16 digits:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1
            let article = Article::parse(
                b"220 0000002147483647 <max@test>\r\nSubject: max\r\n\r\nbody\r\n.\r\n",
            )
            .unwrap();
            assert_eq!(
                article.article_number,
                Some(ArticleNumber::from(protocol::MAX_ARTICLE_NUMBER))
            );
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_header_without_required_space() {
            // RFC 3977 section 3.6 defines article header lines as a header
            // name, colon, space, header content, and CRLF in that order:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.6
            for (name, input) in [
                (
                    "ARTICLE header field",
                    b"220 1 <space@test>\r\nSubject:good\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "HEAD header field",
                    b"221 1 <space@test>\r\nSubject:good\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE folded header missing required SP after colon CRLF",
                    b"220 1 <space@test>\r\nSubject:\r\n\tgood\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "HEAD folded header missing required SP after colon CRLF",
                    b"221 1 <space@test>\r\nSubject:\r\n\tgood\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    Article::parse(input).is_err(),
                    "{name}: RFC 3977 article header field should require SP after colon"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_accepts_header_content_after_colon_crlf_space() {
            // RFC 3977 section 9.7 defines a header as header-name ":"
            // [CRLF] SP header-content CRLF, so header content may start on
            // the next physical line after a colon-CRLF-space sequence:
            // https://www.rfc-editor.org/rfc/rfc3977#section-9.7
            for (name, input, expected) in [
                (
                    "ARTICLE header content starts after colon CRLF SP",
                    b"220 1 <fold@test>\r\nSubject:\r\n folded subject\r\n\r\nbody\r\n.\r\n"
                        .as_slice(),
                    b"folded subject".as_slice(),
                ),
                (
                    "HEAD header content starts after colon CRLF SP",
                    b"221 1 <fold@test>\r\nSubject:\r\n folded subject\r\n.\r\n".as_slice(),
                    b"folded subject".as_slice(),
                ),
            ] {
                let article = Article::parse(input).unwrap();
                assert_eq!(
                    article
                        .headers
                        .as_ref()
                        .and_then(|headers| headers.get("Subject")),
                    Some(expected),
                    "{name}: RFC 3977 header parser should accept colon CRLF SP content"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_empty_folded_header_line() {
            // RFC 3977 section 3.6 permits folded header lines but requires
            // some octet other than space or tab between any two CRLF pairs:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.6
            for (name, input) in [
                (
                    "ARTICLE folded header",
                    b"220 1 <fold@test>\r\nSubject: good\r\n \t\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "HEAD folded header",
                    b"221 1 <fold@test>\r\nSubject: good\r\n \t\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    Article::parse(input).is_err(),
                    "{name}: RFC 3977 folded header line should contain a non-WSP octet"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_missing_header_block() {
            // RFC 3977 section 3.6 requires articles to contain one or more
            // header lines. Section 9.4.3 also defines HEAD content as
            // 1*header:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.6
            for (name, input) in [
                (
                    "ARTICLE empty header block",
                    b"220 1 <headers@test>\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "HEAD empty header block",
                    b"221 1 <headers@test>\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    Article::parse(input).is_err(),
                    "{name}: RFC 3977 article-family response should contain at least one header"
                );
            }
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_nul_octets() {
            // RFC 3977 section 3.6 says an article MUST NOT include NUL, and
            // section 9.8 excludes NUL from B-CHAR multiline data:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.6
            for (name, input) in [
                (
                    "ARTICLE header content NUL",
                    b"220 1 <nul@test>\r\nSubject: bad\0value\r\n\r\nbody\r\n.\r\n".as_slice(),
                ),
                (
                    "ARTICLE folded header content NUL",
                    b"220 1 <nul@test>\r\nSubject: good\r\n bad\0value\r\n\r\nbody\r\n.\r\n"
                        .as_slice(),
                ),
                (
                    "ARTICLE body NUL",
                    b"220 1 <nul@test>\r\nSubject: ok\r\n\r\nbad\0body\r\n.\r\n".as_slice(),
                ),
                (
                    "BODY content NUL",
                    b"222 1 <nul@test>\r\nbad\0body\r\n.\r\n".as_slice(),
                ),
            ] {
                assert!(
                    Article::parse(input).is_err(),
                    "{name}: RFC 3977 article-family response should reject NUL octets"
                );
            }
        }

        #[tokio::test]
        async fn rfc3977_compliance_server_returns_501_for_syntax_error_not_article_body() {
            // RFC 3977 sections 3.2.1 and 6.2.1 reserve 501 for command syntax
            // errors. A malformed ARTICLE line must not be treated as a valid fetch:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1
            let input = b"ARTICLE <a@b> extra\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_group_and_listgroup_responses_match_selected_group() {
            // RFC 3977 sections 6.1.1 and 6.1.2 require GROUP and LISTGROUP
            // responses to describe the requested selected group, not a fixed
            // fixture group:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "GROUP comp.lang.rust describes comp.lang.rust",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP comp.lang.rust\r\n",
                    expected: GROUP_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "GROUP empty.test makes current article invalid",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP empty.test\r\n",
                    expected: b"211 0 0 0 empty.test\r\n",
                },
                ServerResponseCase {
                    name: "GROUP valid but nonexistent group returns 411",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP example.valid\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP comp.lang.rust describes comp.lang.rust",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP comp.lang.rust\r\n",
                    expected: LISTGROUP_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP empty.test returns empty selected group",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP empty.test\r\n",
                    expected: b"211 0 0 0 empty.test\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP valid but nonexistent group returns 411",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP example.valid\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "current LISTGROUP follows selected comp.lang.rust",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP comp.lang.rust\r\nLISTGROUP\r\n",
                    expected: b"211 1 1 1 comp.lang.rust\r\n211 1 1 1 comp.lang.rust\r\n1\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "current LISTGROUP follows selected empty.test",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP empty.test\r\nLISTGROUP\r\n",
                    expected: b"211 0 0 0 empty.test\r\n211 0 0 0 empty.test\r\n.\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_group_state_matrix_is_stable_with_article_dir() {
            // RFC 3977 section 6.1.1 defines GROUP in terms of the selected
            // group state. Enabling a local article backend must not change the
            // selected group's count/low/high summary or 411 handling:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1
            let article_dir = unique_temp_dir("rfc-group-article-dir");
            fs::create_dir_all(&article_dir).unwrap();

            let mut args = test_args();
            args.article_dir = Some(article_dir.clone());
            let config = Arc::new(ServerConfig::from_args(args));

            assert_red_server_response_cases_with_config(
                config,
                &[
                    ServerResponseCase {
                        name: "GROUP alt.test with article_dir",
                        reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        input: b"GROUP alt.test\r\n",
                        expected: GROUP_RESPONSE,
                    },
                    ServerResponseCase {
                        name: "GROUP comp.lang.rust with article_dir",
                        reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        input: b"GROUP comp.lang.rust\r\n",
                        expected: GROUP_COMP_RESPONSE,
                    },
                    ServerResponseCase {
                        name: "GROUP empty.test with article_dir",
                        reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        input: b"GROUP empty.test\r\n",
                        expected: GROUP_EMPTY_RESPONSE,
                    },
                    ServerResponseCase {
                        name: "GROUP nonexistent group with article_dir",
                        reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        input: b"GROUP example.valid\r\n",
                        expected: b"411 no such newsgroup\r\n",
                    },
                ],
            )
            .await;

            fs::remove_dir_all(article_dir).unwrap();
        }

        #[tokio::test]
        async fn rfc3977_compliance_selected_group_article_bounds_are_enforced() {
            // RFC 3977 sections 6.1, 6.2, and 8 require article-number
            // selectors and navigation to be scoped to the selected group:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "NEXT at end of one-article group",
                    reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP comp.lang.rust\r\nNEXT\r\n",
                    expected: b"421 no next article in this group\r\n",
                },
                ServerResponseCase {
                    name: "ARTICLE current in empty group",
                    reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                    input: b"GROUP empty.test\r\nARTICLE\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "HEAD current in empty group",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"GROUP empty.test\r\nHEAD\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "BODY current in empty group",
                    reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"GROUP empty.test\r\nBODY\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "STAT current in empty group",
                    reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"GROUP empty.test\r\nSTAT\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "LAST in empty group",
                    reference: "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"GROUP empty.test\r\nLAST\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "NEXT in empty group",
                    reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP empty.test\r\nNEXT\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "OVER current in empty group",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP empty.test\r\nOVER\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR current in empty group",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP empty.test\r\nHDR Subject\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR current in empty group",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP empty.test\r\nXHDR Subject\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "ARTICLE outside one-article group",
                    reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                    input: b"GROUP comp.lang.rust\r\nARTICLE 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "HEAD outside one-article group",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"GROUP comp.lang.rust\r\nHEAD 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "BODY outside one-article group",
                    reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"GROUP comp.lang.rust\r\nBODY 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "STAT outside one-article group",
                    reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"GROUP comp.lang.rust\r\nSTAT 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "OVER outside one-article group",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP comp.lang.rust\r\nOVER 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "HDR outside one-article group",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP comp.lang.rust\r\nHDR Subject 2\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP explicit range outside one-article group",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP comp.lang.rust 2-3\r\n",
                    expected: LISTGROUP_COMP_EMPTY_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_last_before_group_returns_412_no_group_selected() {
            // RFC 3977 section 6.1.3 defines 412 when LAST is used before a group
            // has been selected:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3
            let input = b"LAST\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"412 no newsgroup selected\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_next_before_group_returns_412_no_group_selected() {
            // RFC 3977 section 6.1.4 defines 412 when NEXT is used before a group
            // has been selected:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4
            let input = b"NEXT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"412 no newsgroup selected\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_last_next_current_article_state_matrix() {
            // RFC 3977 sections 6.1.1, 6.1.3, and 6.1.4 require GROUP to set
            // the current article to the first article, then LAST/NEXT must
            // apply first/last article edge responses:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "LAST after GROUP at first article",
                    reference: "RFC 3977 section 6.1.3",
                    input: b"GROUP alt.test\r\nLAST\r\n",
                    expected: b"422 no previous article in this group\r\n",
                },
                ServerResponseCase {
                    name: "NEXT after GROUP advances from first article",
                    reference: "RFC 3977 section 6.1.4",
                    input: b"GROUP alt.test\r\nNEXT\r\n",
                    expected: NEXT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LAST at first article",
                    reference: "RFC 3977 section 6.1.3",
                    input: b"GROUP alt.test\r\nARTICLE 1\r\nLAST\r\n",
                    expected: b"422 no previous article in this group\r\n",
                },
                ServerResponseCase {
                    name: "NEXT at last article",
                    reference: "RFC 3977 section 6.1.4",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nNEXT\r\n",
                    expected: b"421 no next article in this group\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_last_next_move_relative_to_current_article() {
            // RFC 3977 sections 6.1.3 and 6.1.4 define LAST and NEXT as moving
            // to the previous or next article relative to the current article,
            // not as fixed jumps to one canned article number:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "LAST from article 2 moves to article 1",
                    reference: "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nLAST\r\n",
                    expected: LAST_RESPONSE,
                },
                ServerResponseCase {
                    name: "LAST from article 3 moves to article 2",
                    reference: "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nLAST\r\n",
                    expected: NAVIGATION_ARTICLE_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEXT from article 2 moves to article 3",
                    reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nNEXT\r\n",
                    expected: NAVIGATION_ARTICLE_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEXT in one-article group has no next article",
                    reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP comp.lang.rust\r\nNEXT\r\n",
                    expected: b"421 no next article in this group\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_last_next_preserve_current_article_on_errors() {
            // RFC 3977 sections 6.1.3 and 6.1.4 define 421/422 as failed
            // navigation responses, and section 6.2 defines 423 as a failed
            // numeric selector response. These failures must not move the
            // current article:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "failed numeric ARTICLE keeps current for LAST",
                    reference: "RFC 3977 sections 6.1.3 and 6.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nARTICLE 999\r\nLAST\r\n",
                    expected: LAST_RESPONSE,
                },
                ServerResponseCase {
                    name: "failed numeric HEAD keeps current for NEXT",
                    reference: "RFC 3977 sections 6.1.4 and 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nHEAD 999\r\nNEXT\r\n",
                    expected: NAVIGATION_ARTICLE_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "LAST failure at first article keeps current for NEXT",
                    reference: "RFC 3977 sections 6.1.3 and 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"GROUP alt.test\r\nLAST\r\nNEXT\r\n",
                    expected: NEXT_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEXT failure at last article keeps current for LAST",
                    reference: "RFC 3977 sections 6.1.3 and 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nNEXT\r\nLAST\r\n",
                    expected: NAVIGATION_ARTICLE_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "message-id ARTICLE does not change current for NEXT",
                    reference: "RFC 3977 sections 6.1.4 and 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nARTICLE <msgid@example.invalid>\r\nNEXT\r\n",
                    expected: NAVIGATION_ARTICLE_3_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_article_numeric_before_group_returns_412() {
            // RFC 3977 section 6.2 requires numeric article selectors to fail
            // with 412 when no group is selected:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "ARTICLE numeric before GROUP",
                    reference: "RFC 3977 section 6.2.1",
                    input: b"ARTICLE 2\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HEAD numeric before GROUP",
                    reference: "RFC 3977 section 6.2.2",
                    input: b"HEAD 2\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "BODY numeric before GROUP",
                    reference: "RFC 3977 section 6.2.3",
                    input: b"BODY 2\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "STAT numeric before GROUP",
                    reference: "RFC 3977 section 6.2.4",
                    input: b"STAT 2\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_article_file_backend_preserves_selector_state_and_errors() {
            // RFC 3977 section 6.2.1 keeps numeric ARTICLE selectors scoped to
            // the selected group even when articles are served from a local store:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1
            let article_dir = unique_temp_dir("rfc-article-dir");
            let response =
                b"220 2 <article.2@test> article follows\r\nSubject: stored\r\n\r\nbody\r\n.\r\n";
            let path = article_id_tree_path(&article_dir, 2);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, response).unwrap();

            let message_response =
                b"220 1 <stored@ngPost> article follows\r\nSubject: message\r\n\r\nbody\r\n.\r\n";
            let message_id = MessageId::from_borrowed("<stored@ngPost>").unwrap();
            let message_path = message_id_tree_path(&article_dir, &message_id);
            fs::create_dir_all(message_path.parent().unwrap()).unwrap();
            fs::write(&message_path, message_response).unwrap();

            let mut args = test_args();
            args.article_dir = Some(article_dir.clone());
            let config = Arc::new(ServerConfig::from_args(args));
            assert_red_server_response_cases_with_config(
                config.clone(),
                &[
                    ServerResponseCase {
                        name: "stored numeric ARTICLE before GROUP",
                        reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                        input: b"ARTICLE 2\r\n",
                        expected: b"412 no newsgroup selected\r\n",
                    },
                    ServerResponseCase {
                        name: "stored missing message-id ARTICLE",
                        reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                        input: b"ARTICLE <missing@ngPost>\r\n",
                        expected: b"430 no article with that message-id\r\n",
                    },
                ],
            )
            .await;

            let (output, _) =
                run_session_with_input(config.clone(), b"GROUP alt.test\r\nARTICLE 3\r\n").await;
            assert!(
                without_greeting(&output).ends_with(b"423 no article with that number\r\n"),
                "RFC 3977 missing stored numeric ARTICLE should end with 423, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );

            let (output, _) = run_session_with_input(
                config,
                b"GROUP alt.test\r\nARTICLE 2\r\nARTICLE\r\nARTICLE <stored@ngPost>\r\nSTAT\r\n",
            )
            .await;
            assert!(
                without_greeting(&output).windows(response.len()).count() >= 2,
                "RFC 3977 current ARTICLE must read the selected stored article, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );
            assert!(
                without_greeting(&output)
                    .ends_with(b"223 2 <article.2@test> article retrieved\r\n"),
                "RFC 3977 stored numeric ARTICLE must set current article, while message-id ARTICLE must not change it, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );

            fs::remove_dir_all(article_dir).unwrap();
        }

        #[tokio::test]
        async fn rfc3977_compliance_article_family_numeric_selectors_echo_selected_article() {
            // RFC 3977 sections 6.2.1 through 6.2.4 require successful
            // ARTICLE/HEAD/BODY/STAT responses to include the selected article
            // number and message-id, not a fixed fixture identity:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2
            for (name, input, expected_prefix) in [
                (
                    "ARTICLE numeric selector",
                    b"GROUP alt.test\r\nARTICLE 2\r\n".as_slice(),
                    b"220 2 <article.2@nntpbench.local> article follows\r\n".as_slice(),
                ),
                (
                    "HEAD numeric selector",
                    b"GROUP alt.test\r\nHEAD 2\r\n".as_slice(),
                    b"221 2 <article.2@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
                (
                    "BODY numeric selector",
                    b"GROUP alt.test\r\nBODY 2\r\n".as_slice(),
                    b"222 2 <article.2@nntpbench.local> body follows\r\n".as_slice(),
                ),
                (
                    "STAT numeric selector",
                    b"GROUP alt.test\r\nSTAT 2\r\n".as_slice(),
                    b"223 2 <article.2@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
                (
                    "ARTICLE current selector after GROUP",
                    b"GROUP alt.test\r\nARTICLE\r\n".as_slice(),
                    b"220 1 <article.1@nntpbench.local> article follows\r\n".as_slice(),
                ),
                (
                    "HEAD current selector after ARTICLE 2",
                    b"GROUP alt.test\r\nARTICLE 2\r\nHEAD\r\n".as_slice(),
                    b"221 2 <article.2@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
                (
                    "BODY current selector after ARTICLE 2",
                    b"GROUP alt.test\r\nARTICLE 2\r\nBODY\r\n".as_slice(),
                    b"222 2 <article.2@nntpbench.local> body follows\r\n".as_slice(),
                ),
                (
                    "STAT current selector after ARTICLE 2",
                    b"GROUP alt.test\r\nARTICLE 2\r\nSTAT\r\n".as_slice(),
                    b"223 2 <article.2@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
            ] {
                let (output, _) = run_session_with_input(test_config(), input).await;
                let actual = without_greeting(&output);
                assert!(
                    actual
                        .windows(expected_prefix.len())
                        .any(|window| window == expected_prefix),
                    "{name}: expected RFC 3977 response prefix {:?}, got {:?}",
                    String::from_utf8_lossy(expected_prefix),
                    String::from_utf8_lossy(actual)
                );
            }

            let input = b"GROUP alt.test\r\nARTICLE 2\r\nSTAT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert!(
                without_greeting(&output)
                    .ends_with(b"223 2 <article.2@nntpbench.local> article retrieved\r\n"),
                "RFC 3977 current STAT should report current article 2, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_article_family_message_id_selectors_do_not_change_current_article()
         {
            // RFC 3977 section 6.2 requires message-id forms to return the
            // requested message-id with article number 0 when group membership
            // is not asserted, and to leave current group/article state alone:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2
            for (name, input, expected_prefix) in [
                (
                    "ARTICLE message-id selector",
                    b"ARTICLE <by-id@nntpbench.local>\r\n".as_slice(),
                    b"220 0 <by-id@nntpbench.local> article follows\r\n".as_slice(),
                ),
                (
                    "HEAD message-id selector",
                    b"HEAD <by-id@nntpbench.local>\r\n".as_slice(),
                    b"221 0 <by-id@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
                (
                    "BODY message-id selector",
                    b"BODY <by-id@nntpbench.local>\r\n".as_slice(),
                    b"222 0 <by-id@nntpbench.local> body follows\r\n".as_slice(),
                ),
                (
                    "STAT message-id selector",
                    b"STAT <by-id@nntpbench.local>\r\n".as_slice(),
                    b"223 0 <by-id@nntpbench.local> article retrieved\r\n".as_slice(),
                ),
            ] {
                let (output, _) = run_session_with_input(test_config(), input).await;
                let actual = without_greeting(&output);
                assert!(
                    actual.starts_with(expected_prefix),
                    "{name}: expected RFC 3977 message-id response prefix {:?}, got {:?}",
                    String::from_utf8_lossy(expected_prefix),
                    String::from_utf8_lossy(actual)
                );
            }

            let input =
                b"GROUP alt.test\r\nARTICLE 2\r\nARTICLE <by-id@nntpbench.local>\r\nSTAT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert!(
                without_greeting(&output)
                    .ends_with(b"223 2 <article.2@nntpbench.local> article retrieved\r\n"),
                "RFC 3977 message-id ARTICLE must not change current article, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_posting_disabled_returns_440_for_post() {
            // RFC 3977 section 6.3.1 defines 440 when posting is not permitted:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1
            let input = b"POST\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"440 posting not permitted\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_ihave_rejected_on_reader_server_without_transfer_state() {
            // RFC 3977 section 6.3.2 defines IHAVE transfer responses including
            // 435/436 rejections. A mock reader server should not invite transfer:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2
            let input = b"IHAVE <article@test>\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"435 article not wanted\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_newgroups_invalid_date_returns_501() {
            // RFC 3977 sections 7.3.1 and 9.8 require syntactically valid date
            // and time arguments:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1
            let input = b"NEWGROUPS 20261301 000000 GMT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_newnews_invalid_wildmat_returns_501() {
            // RFC 3977 sections 4 and 7.4.1 require a valid wildmat argument:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1
            let input = b"NEWNEWS ! 20260101 000000 GMT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_date_response_reflects_current_utc_date() {
            // RFC 3977 section 7.1 says DATE returns the server's current date
            // and time in UTC, not a fixed fixture timestamp:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.1
            let input = b"DATE\r\n";
            let before = current_date_response();
            let (output, _) = run_session_with_input(test_config(), input).await;
            let after = current_date_response();
            assert_current_date_response(without_greeting(&output), before, after);
        }

        #[tokio::test]
        async fn rfc3977_compliance_over_invalid_selector_returns_501() {
            // RFC 3977 sections 8.3.1 and 9.8 require an article range,
            // message-id, or current article selector for OVER:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.3.1
            let input = b"OVER 0\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_invalid_header_name_returns_501() {
            // RFC 3977 section 8.5.1 requires a valid header field name.
            // A trailing colon is not part of the field-name token:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1
            let input = b"HDR Subject: 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_accepts_metadata_names_with_leading_colon() {
            // RFC 3977 section 8.5.2 permits metadata item names with a leading
            // colon, such as ":bytes":
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2
            let input = b"GROUP alt.test\r\nHDR :bytes 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                text.ends_with("\r\n225 headers follow\r\n1 123\r\n.\r\n"),
                "RFC 3977 HDR metadata names must be accepted, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_capabilities_do_not_advertise_unavailable_extensions() {
            // RFC 3977 section 3.3 requires CAPABILITIES to describe available
            // protocol extensions. RFC 4642 STARTTLS, RFC 4643 SASL, and RFC 4644
            // STREAMING must not be advertised when their commands are unavailable.
            // RFC 4643 section 2.1 likewise only advertises AUTHINFO variants
            // that are supported by the server.
            // Section 3.4.2 also reserves MODE-READER for mode-switching transit
            // mode; this server offers reader commands immediately:
            // Sections 5.2, 7.6, 8.3, and 8.5 require advertised LIST, OVER,
            // HDR, and NEWNEWS forms to match the implemented reader surface:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.3
            // https://www.rfc-editor.org/rfc/rfc3977#section-5.2
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.1
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.4.2
            let (output, _) = run_session_with_input(test_config(), b"CAPABILITIES\r\n").await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            let required = [
                "101 Capability list:\r\n",
                "VERSION 2\r\n",
                "READER\r\n",
                "LIST ACTIVE ACTIVE.TIMES DISTRIB.PATS NEWSGROUPS OVERVIEW.FMT HEADERS\r\n",
                "OVER MSGID\r\n",
                "HDR\r\n",
                "NEWNEWS\r\n",
                ".\r\n",
            ];
            for line in required {
                assert!(
                    text.contains(line),
                    "missing required RFC 3977 capability line {line:?}, got {text:?}"
                );
            }
            assert!(
                text == String::from_utf8_lossy(CAPABILITIES_RESPONSE),
                "RFC 3977 CAPABILITIES output should advertise exactly the supported reader extensions, got {text:?}"
            );
            assert!(
                !text.contains("AUTHINFO")
                    && !text.contains("STARTTLS")
                    && !text.contains("SASL")
                    && !text.contains("STREAMING")
                    && !text.contains("MODE-READER"),
                "advertised unavailable extension capability, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_capabilities_after_mode_reader_still_omit_mode_reader() {
            // RFC 3977 section 3.4.2 requires reading mode to advertise READER and
            // not advertise MODE-READER after a successful MODE READER command:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.4.2
            let input = b"MODE READER\r\nCAPABILITIES\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                (text.starts_with("200 ") || text.starts_with("201 "))
                    && text.contains("\r\nREADER\r\n")
                    && !text.contains("MODE-READER"),
                "RFC 3977 reading-mode capabilities should omit MODE-READER, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc4643_compliance_plaintext_user_pass_not_advertised_or_accepted() {
            // RFC 4643 sections 2.1 and 2.3.2 say AUTHINFO USER/PASS should
            // not be advertised without an active strong encryption layer, and
            // PASS must not be implemented without TLS support. RFC 3977 section
            // 3.2.1 defines 483 for insufficient security:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.3.2
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "AUTHINFO USER rejected before TLS",
                    reference: "RFC 4643 section 2.3.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.3.2",
                    input: b"AUTHINFO USER bench\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO PASS rejected before TLS",
                    reference: "RFC 4643 section 2.3.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.3.2",
                    input: b"AUTHINFO PASS pass\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO USER does not enable PASS without TLS",
                    reference: "RFC 4643 section 2.3.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.3.2",
                    input: b"AUTHINFO USER bench\r\nAUTHINFO PASS pass\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n483 command unavailable until TLS has been negotiated\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4642_compliance_starttls_without_tls_support_returns_502() {
            // RFC 4642 section 2.2 requires STARTTLS to begin TLS negotiation after
            // a 382 response. A server that cannot negotiate TLS must reject it:
            // https://www.rfc-editor.org/rfc/rfc4642#section-2.2
            let input = b"STARTTLS\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"502 command unavailable\r\n", &output, "RFC 4642");
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_pass_before_tls_is_rejected() {
            // RFC 4643 section 2.3.2 says AUTHINFO PASS must not be
            // implemented without TLS support, and 483 reports an insufficiently
            // secure datastream:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.3.2
            let input = b"AUTHINFO PASS bench-pass\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(
                input,
                b"483 command unavailable until TLS has been negotiated\r\n",
                &output,
                "RFC 4643",
            );
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_sasl_unavailable_with_valid_syntax() {
            // RFC 4643 section 2.1 says AUTHINFO without arguments means no
            // authentication commands are permitted in the current state.
            // Section 2.4.1 still allows AUTHINFO SASL to include an optional
            // base64 initial response; valid syntax should reach the same
            // unavailable-command response, not a syntax error:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.1
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "SASL mechanism unavailable when AUTHINFO has no arguments",
                    reference: "RFC 4643 sections 2.1 and 2.4.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.1",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL one-character mechanism",
                    reference: "RFC 4422 section 3.1 permits 1 to 20 character SASL mechanism names https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL X\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL 20-character mechanism",
                    reference: "RFC 4422 section 3.1 permits SASL mechanism names up to 20 characters https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL ABCDEFGHIJKLMNOPQRST\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL mechanism accepts digits",
                    reference: "RFC 4422 section 3.1 permits digits in SASL mechanism names https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL SCRAM-SHA-256\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL mechanism accepts underscore",
                    reference: "RFC 4422 section 3.1 permits underscore in SASL mechanism names https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL TEST_MECH\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL zero-length initial response marker",
                    reference: "RFC 4643 section 2.4.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM =\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL padded base64 initial response",
                    reference: "RFC 4643 section 2.4.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM YQ==\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "SASL underscore mechanism with initial response",
                    reference: "RFC 4643 section 2.4.1 and RFC 4422 section 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1",
                    input: b"AUTHINFO SASL TEST_MECH YWJj\r\n",
                    expected: b"502 command unavailable\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_sasl_initial_response_may_exceed_512_octets() {
            // RFC 4643 section 2.4.1 raises the AUTHINFO SASL command-line
            // limit above RFC 3977's 512-octet base limit when an initial
            // response is present:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1
            let mut input = b"AUTHINFO SASL BENCH ".to_vec();
            input.extend(std::iter::repeat_n(b"QUJD".as_slice(), 130).flatten());
            input.extend_from_slice(crate::CRLF);
            assert!(input.len() > protocol::MAX_INITIAL_RESPONSE_LINE_BYTES);

            let (output, error) =
                run_session_with_input_allowing_server_error(test_config(), &input).await;
            assert!(
                error.is_none() && without_greeting(&output) == b"502 command unavailable\r\n",
                "RFC 4643 long AUTHINFO SASL should parse before unsupported-command handling, got error {:?} and output {:?}",
                error,
                String::from_utf8_lossy(&output)
            );
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_sasl_rejects_malformed_initial_response() {
            // RFC 4643 section 2.4.2 requires SASL initial responses to use
            // valid base64 syntax; padding cannot appear in the middle:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.4.2
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "SASL padding in middle",
                    reference: "RFC 4643 section 2.4.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.2",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM AAA=BBB\r\n",
                    expected: b"504 base64 encoding error\r\n",
                },
                ServerResponseCase {
                    name: "SASL excessive padding",
                    reference: "RFC 4643 section 2.4.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.2",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM Y===\r\n",
                    expected: b"504 base64 encoding error\r\n",
                },
                ServerResponseCase {
                    name: "SASL non-quad base64 length",
                    reference: "RFC 4643 section 2.4.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.4.2",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM Y\r\n",
                    expected: b"504 base64 encoding error\r\n",
                },
                ServerResponseCase {
                    name: "SASL initial response extra argument",
                    reference: "RFC 4643 section 2.4.1 permits only a mechanism and optional initial response https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM YQ== extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "SASL zero-length marker extra argument",
                    reference: "RFC 4643 section 2.4.1 permits only a mechanism and optional initial response https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1",
                    input: b"AUTHINFO SASL MADE-UP-MECHANISM = extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_sasl_rejects_malformed_mechanism_names() {
            // RFC 4643 section 2.2 uses SASL mechanism names. RFC 4422 section
            // 3.1 defines those names as 1 to 20 ASCII uppercase letters,
            // digits, hyphens, and underscores:
            // https://www.rfc-editor.org/rfc/rfc4643#section-2.2
            // https://www.rfc-editor.org/rfc/rfc4422#section-3.1
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "SASL mechanism rejects lowercase",
                    reference: "RFC 4422 section 3.1 https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL plain\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "SASL mechanism rejects dot",
                    reference: "RFC 4422 section 3.1 https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL PLAIN.TEST\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "SASL mechanism rejects over 20 characters",
                    reference: "RFC 4422 section 3.1 https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL ABCDEFGHIJKLMNOPQRSTU\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "SASL mechanism rejects lowercase with initial response",
                    reference: "RFC 4422 section 3.1 https://www.rfc-editor.org/rfc/rfc4422#section-3.1",
                    input: b"AUTHINFO SASL plain YQ==\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4644_compliance_check_not_advertised_as_streaming_returns_502() {
            // RFC 4644 section 2 makes CHECK part of the streaming extension. A
            // server that does not advertise STREAMING should reject CHECK:
            // https://www.rfc-editor.org/rfc/rfc4644#section-2
            let input = b"CHECK <check@test>\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"502 command unavailable\r\n", &output, "RFC 4644");
        }

        #[tokio::test]
        async fn rfc4644_compliance_takethis_not_advertised_as_streaming_returns_502() {
            // RFC 4644 section 2 makes TAKETHIS part of the streaming extension.
            // Without STREAMING capability advertisement, TAKETHIS is unavailable:
            // https://www.rfc-editor.org/rfc/rfc4644#section-2
            let input = b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"502 command unavailable\r\n", &output, "RFC 4644");
        }

        #[tokio::test]
        async fn rfc4644_compliance_streaming_unavailable_state_and_body_matrix() {
            // RFC 4644 section 2 requires STREAMING capability advertisement
            // before clients use CHECK/TAKETHIS. This reader server omits that
            // capability, so selected group/current article state must not
            // enable streaming, and pipelined TAKETHIS bodies must be discarded
            // without 238/239/431/438/439 streaming semantics:
            // https://www.rfc-editor.org/rfc/rfc4644#section-2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "CHECK remains unavailable after MODE READER",
                    reference: "RFC 4644 section 2 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"MODE READER\r\nCHECK <check@test>\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "CHECK remains unavailable after GROUP",
                    reference: "RFC 4644 section 2 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"GROUP alt.test\r\nCHECK <check@test>\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "CHECK remains unavailable after current article",
                    reference: "RFC 4644 section 2 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nCHECK <check@test>\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "TAKETHIS remains unavailable after MODE READER",
                    reference: "RFC 4644 section 2 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"MODE READER\r\nTAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "TAKETHIS remains unavailable after GROUP",
                    reference: "RFC 4644 section 2 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"GROUP alt.test\r\nTAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\n",
                    expected: b"502 command unavailable\r\n",
                },
                ServerResponseCase {
                    name: "TAKETHIS discards pipelined body before QUIT",
                    reference: "RFC 4644 section 2 and RFC 3977 section 3.1.1 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nQUIT\r\n",
                    expected: b"205 closing connection\r\n",
                },
                ServerResponseCase {
                    name: "lowercase TAKETHIS discards pipelined body before QUIT",
                    reference: "RFC 4644 section 2 and RFC 3977 section 3.1.1 https://www.rfc-editor.org/rfc/rfc4644#section-2",
                    input: b"takethis <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nQUIT\r\n",
                    expected: b"205 closing connection\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc2980_compliance_xhdr_uses_221_response_code() {
            // RFC 2980 section 2.6 specifies XHDR responses with response code
            // 221, not the RFC 3977 HDR 225 code:
            // https://www.rfc-editor.org/rfc/rfc2980#section-2.6
            let (output, _) =
                run_session_with_input(test_config(), b"GROUP alt.test\r\nXHDR Subject 1\r\n")
                    .await;
            assert!(
                without_greeting(&output)
                    .windows(b"\r\n221 ".len())
                    .any(|window| window == b"\r\n221 "),
                "RFC 2980 XHDR should use 221, got {:?}",
                String::from_utf8_lossy(without_greeting(&output))
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_capabilities_keyword_argument_matrix() {
            // RFC 3977 section 5.2 defines CAPABILITIES [keyword]. Unknown
            // keyword arguments still receive the normal 101 capability list,
            // while non-keyword or extra arguments are syntax errors:
            // https://www.rfc-editor.org/rfc/rfc3977#section-5.2
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "CAPABILITIES unknown keyword",
                    reference: "RFC 3977 section 5.2 https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                    input: b"CAPABILITIES AUTOUPDATE\r\n",
                    expected: CAPABILITIES_RESPONSE,
                },
                ServerResponseCase {
                    name: "CAPABILITIES lowercase keyword",
                    reference: "RFC 3977 sections 5.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                    input: b"CAPABILITIES autoupdate\r\n",
                    expected: CAPABILITIES_RESPONSE,
                },
                ServerResponseCase {
                    name: "CAPABILITIES keyword with dot",
                    reference: "RFC 3977 sections 5.2 and 9.8 permit dot in keyword rest characters https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES VENDOR.FEATURE\r\n",
                    expected: CAPABILITIES_RESPONSE,
                },
                ServerResponseCase {
                    name: "CAPABILITIES keyword with hyphen",
                    reference: "RFC 3977 sections 5.2 and 9.8 permit hyphen in keyword rest characters https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES VENDOR-FEATURE\r\n",
                    expected: CAPABILITIES_RESPONSE,
                },
                ServerResponseCase {
                    name: "CAPABILITIES one-character non-keyword",
                    reference: "RFC 3977 sections 5.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES X\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CAPABILITIES two-character non-keyword",
                    reference: "RFC 3977 section 9.8 requires keyword rest to contain at least two characters https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES XY\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CAPABILITIES numeric non-keyword",
                    reference: "RFC 3977 sections 5.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES 123\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CAPABILITIES underscore non-keyword",
                    reference: "RFC 3977 section 9.8 excludes underscore from keyword rest characters https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"CAPABILITIES VENDOR_FEATURE\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CAPABILITIES extra keyword token",
                    reference: "RFC 3977 sections 5.2 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                    input: b"CAPABILITIES AUTOUPDATE EXTRA\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_posting_disabled_rejects_pipelined_body_before_next_command() {
            // RFC 3977 section 6.3.1 requires 440 when posting is prohibited.
            // The mock server may still discard an already-sent body to recover
            // the next command, but it must not emit 340/240:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1
            let input = b"POST\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_eq!(
                without_greeting(&output),
                b"440 posting not permitted\r\n205 closing connection\r\n",
                "RFC 3977 disabled POST should reject without 340/240 and recover QUIT"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_ihave_rejection_consumes_pipelined_body_before_next_command() {
            // RFC 3977 section 6.3.2 permits 435 when an article is not wanted.
            // The mock server may discard an already-sent body to recover the
            // next command, but it must not emit 335/235 when rejecting:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2
            let input = b"IHAVE <article@test>\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_eq!(
                without_greeting(&output),
                b"435 article not wanted\r\n205 closing connection\r\n",
                "RFC 3977 rejected IHAVE should not invite transfer and should recover QUIT"
            );
        }

        #[tokio::test]
        async fn mode_stream_stays_unavailable_and_does_not_change_check_or_takethis() {
            let input = b"CHECK <one@test>\r\nTAKETHIS <one@test>\r\n.\r\nMODE STREAM\r\nCHECK <one@test>\r\nTAKETHIS <one@test>\r\n.\r\nCAPABILITIES\r\nHELP\r\nQUIT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let body = without_greeting(&output);
            let unavailable = b"502 command unavailable\r\n";
            let mut expected = Vec::new();
            expected.extend_from_slice(unavailable);
            expected.extend_from_slice(unavailable);
            expected.extend_from_slice(unavailable);
            expected.extend_from_slice(unavailable);
            expected.extend_from_slice(unavailable);
            expected.extend_from_slice(CAPABILITIES_RESPONSE);
            expected.extend_from_slice(HELP_RESPONSE);
            expected.extend_from_slice(b"205 closing connection\r\n");
            assert_eq!(body, expected.as_slice());
            assert!(
                !body
                    .windows(b"STREAMING".len())
                    .any(|window| window.eq_ignore_ascii_case(b"STREAMING"))
            );
            assert!(!body.windows(b"203 ".len()).any(|window| window == b"203 "));
        }

        #[tokio::test]
        async fn rfc3977_compliance_post_ihave_unavailable_across_reader_states() {
            // RFC 3977 sections 6.3.1 and 6.3.2 keep POST/IHAVE availability
            // independent from selected group and current article state. A reader
            // server that does not accept posting/transfer must keep returning
            // 440/435, and pipelined bodies must not cause 340/335 continuations:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "POST remains disabled after MODE READER",
                    reference: "RFC 3977 section 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                    input: b"MODE READER\r\nPOST\r\n",
                    expected: b"440 posting not permitted\r\n",
                },
                ServerResponseCase {
                    name: "POST remains disabled after GROUP",
                    reference: "RFC 3977 section 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                    input: b"GROUP alt.test\r\nPOST\r\n",
                    expected: b"440 posting not permitted\r\n",
                },
                ServerResponseCase {
                    name: "POST remains disabled after current article is selected",
                    reference: "RFC 3977 section 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nPOST\r\n",
                    expected: b"440 posting not permitted\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE remains unavailable after MODE READER",
                    reference: "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"MODE READER\r\nIHAVE <article@test>\r\n",
                    expected: b"435 article not wanted\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE remains unavailable after GROUP",
                    reference: "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"GROUP alt.test\r\nIHAVE <article@test>\r\n",
                    expected: b"435 article not wanted\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE remains unavailable after current article is selected",
                    reference: "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nIHAVE <article@test>\r\n",
                    expected: b"435 article not wanted\r\n",
                },
                ServerResponseCase {
                    name: "POST discards lower-case pipelined article body before QUIT",
                    reference: "RFC 3977 section 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                    input: b"post\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n",
                    expected: b"205 closing connection\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE discards lower-case pipelined article body before QUIT",
                    reference: "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"ihave <article@test>\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n",
                    expected: b"205 closing connection\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_newnews_results_depend_on_requested_datetime() {
            // RFC 3977 section 7.4 requires NEWNEWS results to be selected from
            // the supplied wildmat and date/time arguments:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.4
            let (old_output, _) =
                run_session_with_input(test_config(), b"NEWNEWS alt.* 700101 000000 GMT\r\n").await;
            let (previous_century_output, _) =
                run_session_with_input(test_config(), b"NEWNEWS alt.* 991231 235959 GMT\r\n").await;
            let (same_day_before_cutoff_output, _) =
                run_session_with_input(test_config(), b"NEWNEWS alt.* 99991231 235958 GMT\r\n")
                    .await;
            let (future_output, _) =
                run_session_with_input(test_config(), b"NEWNEWS alt.* 99991231 235959 GMT\r\n")
                    .await;
            assert_eq!(
                without_greeting(&old_output),
                without_greeting(&previous_century_output),
                "RFC 3977 six-digit 99 date should map to the previous century"
            );
            assert_ne!(
                without_greeting(&old_output),
                without_greeting(&future_output),
                "RFC 3977 NEWNEWS should depend on requested date/time, not return a fixture"
            );
            assert_ne!(
                without_greeting(&same_day_before_cutoff_output),
                without_greeting(&future_output),
                "RFC 3977 NEWNEWS should use HHMMSS, not just the yyyymmdd date"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_newnews_wildmat_filters_results() {
            // RFC 3977 section 7.4 requires NEWNEWS to apply the supplied
            // wildmat to the groups searched for new articles:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.4
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "NEWNEWS matching alt wildmat",
                    reference: "RFC 3977 section 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.4",
                    input: b"NEWNEWS alt.* 20260101 000000 GMT\r\n",
                    expected: NEWNEWS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS nonmatching comp wildmat",
                    reference: "RFC 3977 section 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.4",
                    input: b"NEWNEWS comp.lang.* 20260101 000000 GMT\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS nonmatching exact wildmat",
                    reference: "RFC 3977 section 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.4",
                    input: b"NEWNEWS comp.lang.rust 20260101 000000 GMT\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS rightmost negated wildmat excludes alt",
                    reference: "RFC 3977 sections 4.2 and 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"NEWNEWS *,!alt.* 20260101 000000 GMT\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS question wildcard matches alt",
                    reference: "RFC 3977 sections 4.2 and 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"NEWNEWS alt.?est 20260101 000000 GMT\r\n",
                    expected: NEWNEWS_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_help_lists_supported_commands_consistently() {
            // RFC 3977 section 7.2 says HELP returns help text for commands that
            // are understood. The command names should match the actual syntax:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.2
            let (output, _) = run_session_with_input(test_config(), b"HELP\r\n").await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            for command in [
                "ARTICLE",
                "BODY",
                "CAPABILITIES",
                "DATE",
                "GROUP",
                "HDR",
                "HEAD",
                "HELP",
                "LAST",
                "LIST",
                "LISTGROUP",
                "MODE READER",
                "NEWGROUPS",
                "NEWNEWS",
                "NEXT",
                "OVER",
                "QUIT",
                "STAT",
                "XHDR",
                "XOVER",
            ] {
                assert!(
                    text.contains(command),
                    "RFC 3977 HELP should list understood command {command}, got {text:?}"
                );
            }
            for absent in [
                "\nCHECK\r\n",
                "\nTAKETHIS\r\n",
                "\nPOST\r\n",
                "\nIHAVE\r\n",
                "\nAUTHINFO\r\n",
                "\nSTARTTLS\r\n",
                "\nMODE STREAM\r\n",
            ] {
                assert!(
                    !text.contains(absent),
                    "HELP lists a command the reader server does not run: {absent}"
                );
            }
        }

        #[tokio::test]
        async fn reader_persona_help_and_capabilities_match_command_results() {
            let input = b"HELP\r\nCAPABILITIES\r\nAUTHINFO USER name\r\nAUTHINFO PASS secret\r\nAUTHINFO SASL PLAIN\r\nSTARTTLS\r\nPOST\r\nIHAVE <one@test>\r\nCHECK <one@test>\r\nTAKETHIS <one@test>\r\n.\r\nMODE STREAM\r\nQUIT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let body = without_greeting(&output);
            let mut expected = Vec::new();
            expected.extend_from_slice(HELP_RESPONSE);
            expected.extend_from_slice(CAPABILITIES_RESPONSE);
            expected
                .extend_from_slice(b"483 command unavailable until TLS has been negotiated\r\n");
            expected
                .extend_from_slice(b"483 command unavailable until TLS has been negotiated\r\n");
            expected.extend_from_slice(b"502 command unavailable\r\n");
            expected.extend_from_slice(b"502 command unavailable\r\n");
            expected.extend_from_slice(b"440 posting not permitted\r\n");
            expected.extend_from_slice(b"435 article not wanted\r\n");
            expected.extend_from_slice(b"502 command unavailable\r\n");
            expected.extend_from_slice(b"502 command unavailable\r\n");
            expected.extend_from_slice(b"502 command unavailable\r\n");
            expected.extend_from_slice(b"205 closing connection\r\n");
            assert_eq!(body, expected.as_slice());
            let capabilities = CAPABILITIES_RESPONSE;
            for keyword in [
                b"STARTTLS".as_slice(),
                b"AUTHINFO".as_slice(),
                b"SASL".as_slice(),
                b"STREAMING".as_slice(),
                b"IMPLEMENTATION".as_slice(),
            ] {
                assert!(
                    !capabilities
                        .windows(keyword.len())
                        .any(|window| window.eq_ignore_ascii_case(keyword)),
                    "capability list advertises {}",
                    String::from_utf8_lossy(keyword)
                );
            }
        }

        #[tokio::test]
        async fn rfc3977_compliance_listgroup_range_filters_article_numbers() {
            // RFC 3977 section 6.1.2 says LISTGROUP's optional range limits the
            // article numbers returned in the multi-line body. If the end is
            // less than the start, or the range is beyond the selected group,
            // the command still succeeds with an empty list:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "LISTGROUP explicit group range filters article numbers",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.test 2-3\r\n",
                    expected: LISTGROUP_2_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP leading-zero range filters article numbers",
                    reference: "RFC 3977 sections 3.2.1 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.test 0002-0003\r\n",
                    expected: LISTGROUP_2_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP reversed range is valid and empty",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.test 3-2\r\n",
                    expected: LISTGROUP_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP range above high water is valid and empty",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.test 4-\r\n",
                    expected: LISTGROUP_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP rejects zero range start",
                    reference: "RFC 3977 sections 6.1 and 6.1.2 cap article numbers to 1..2147483647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    input: b"LISTGROUP alt.test 0\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP rejects zero range end",
                    reference: "RFC 3977 sections 6.1 and 6.1.2 cap article numbers to 1..2147483647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    input: b"LISTGROUP alt.test 1-0\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP rejects range above RFC max article number",
                    reference: "RFC 3977 sections 6.1 and 6.1.2 cap article numbers at 2147483647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    input: b"LISTGROUP alt.test 2147483648\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP rejects too many arguments",
                    reference: "RFC 3977 section 6.1.2 permits at most group and range arguments https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.test 1-2 extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP single numeric-looking argument is a group name",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP alt.test\r\nLISTGROUP 3-2\r\n",
                    expected: b"211 3 1 3 alt.test\r\n411 no such newsgroup\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_active_unknown_wildmat_filters_results() {
            // RFC 3977 section 7.6.3 requires LIST ACTIVE to apply the optional
            // wildmat pattern to the returned newsgroups:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3
            let input = b"LIST ACTIVE no.such.*\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(
                input,
                b"215 list of newsgroups follows\r\n.\r\n",
                &output,
                "RFC 3977",
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_active_times_unknown_wildmat_filters_results() {
            // RFC 3977 section 7.6.4 requires LIST ACTIVE.TIMES to apply the
            // optional wildmat pattern:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4
            let input = b"LIST ACTIVE.TIMES no.such.*\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(
                input,
                b"215 information follows\r\n.\r\n",
                &output,
                "RFC 3977",
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_newsgroups_unknown_wildmat_filters_results() {
            // RFC 3977 section 7.6.6 requires LIST NEWSGROUPS to apply the
            // optional wildmat pattern:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6
            let input = b"LIST NEWSGROUPS no.such.*\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(
                input,
                b"215 information follows\r\n.\r\n",
                &output,
                "RFC 3977",
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_wildmat_filters_matching_groups() {
            // RFC 3977 sections 7.6.3, 7.6.4, and 7.6.6 require LIST wildmat
            // arguments to filter returned groups, not just validate syntax:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "LIST ACTIVE unmatched valid wildmat",
                    reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST ACTIVE comp.lang.python\r\n",
                    expected: LIST_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE comp wildmat",
                    reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST ACTIVE comp.lang.*\r\n",
                    expected: LIST_ACTIVE_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE alt wildmat",
                    reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST ACTIVE alt.*\r\n",
                    expected: LIST_ACTIVE_ALT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE empty wildmat",
                    reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST ACTIVE empty.*\r\n",
                    expected: b"215 list of newsgroups follows\r\nempty.test 0000000000 0000000000 y\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "LIST ACTIVE rightmost negated wildmat excludes alt",
                    reference: "RFC 3977 sections 4.2 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"LIST ACTIVE *,!alt.*\r\n",
                    expected: b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\nempty.test 0000000000 0000000000 y\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "LIST ACTIVE rightmost positive wildmat re-includes alt",
                    reference: "RFC 3977 sections 4.2 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"LIST ACTIVE misc.*,!alt.*,alt.*\r\n",
                    expected: LIST_ACTIVE_ALT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE question wildcard matches comp",
                    reference: "RFC 3977 sections 4.2 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"LIST ACTIVE comp.lang.rus?\r\n",
                    expected: LIST_ACTIVE_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE.TIMES comp wildmat",
                    reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                    input: b"LIST ACTIVE.TIMES comp.lang.*\r\n",
                    expected: LIST_ACTIVE_TIMES_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE.TIMES alt wildmat",
                    reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                    input: b"LIST ACTIVE.TIMES alt.*\r\n",
                    expected: LIST_ACTIVE_TIMES_ALT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE.TIMES empty wildmat",
                    reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                    input: b"LIST ACTIVE.TIMES empty.*\r\n",
                    expected: b"215 information follows\r\nempty.test 1715911200 admin@nntpbench.local\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS comp wildmat",
                    reference: "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                    input: b"LIST NEWSGROUPS comp.lang.*\r\n",
                    expected: LIST_NEWSGROUPS_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS rightmost negated wildmat excludes comp",
                    reference: "RFC 3977 sections 4.2 and 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-4.2",
                    input: b"LIST NEWSGROUPS *,!comp.*\r\n",
                    expected: LIST_NEWSGROUPS_ALT_EMPTY_GROUP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS alt wildmat",
                    reference: "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                    input: b"LIST NEWSGROUPS alt.*\r\n",
                    expected: LIST_NEWSGROUPS_ALT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS empty wildmat",
                    reference: "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                    input: b"LIST NEWSGROUPS empty.*\r\n",
                    expected: b"215 information follows\r\nempty.test Empty synthetic benchmark group\r\n.\r\n",
                },
            ])
            .await;

            assert!(
                wildmat_matches("caf?".as_bytes(), "café".as_bytes()),
                "RFC 3977 section 4.2 requires ? to match one UTF-8 character"
            );
            assert!(
                wildmat_matches("ca*é".as_bytes(), "café".as_bytes()),
                "RFC 3977 section 4.2 requires * to match UTF-8 character-aligned text"
            );
            assert!(
                !wildmat_matches("*,!café".as_bytes(), "café".as_bytes()),
                "RFC 3977 section 4.2 applies rightmost matching pattern semantics to UTF-8"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_newgroups_results_depend_on_requested_datetime() {
            // RFC 3977 section 7.3 requires NEWGROUPS results to be selected
            // from the supplied date/time arguments:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.3
            let (old_output, _) =
                run_session_with_input(test_config(), b"NEWGROUPS 700101 000000 GMT\r\n").await;
            let (same_day_before_cutoff_output, _) =
                run_session_with_input(test_config(), b"NEWGROUPS 99991231 235958 GMT\r\n").await;
            let (future_output, _) =
                run_session_with_input(test_config(), b"NEWGROUPS 99991231 235959 GMT\r\n").await;
            assert_ne!(
                without_greeting(&old_output),
                without_greeting(&future_output),
                "RFC 3977 NEWGROUPS should depend on requested date/time, not return a fixture"
            );
            assert_ne!(
                without_greeting(&same_day_before_cutoff_output),
                without_greeting(&future_output),
                "RFC 3977 NEWGROUPS should use HHMMSS, not just the yyyymmdd date"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_newgroups_uses_active_group_line_format() {
            // RFC 3977 section 7.3 says NEWGROUPS results use the same line
            // format as LIST ACTIVE. Section 7.6.3 defines those lines as
            // newsgroup high-water low-water status:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.3
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "NEWGROUPS active-format group state",
                    reference: "RFC 3977 sections 7.3 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.3",
                    input: b"NEWGROUPS 700101 000000 GMT\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS accepts omitted GMT flag",
                    reference: "RFC 3977 section 7.3.1 defines GMT as optional https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS 700101 000000\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS accepts lowercase GMT token",
                    reference: "RFC 3977 sections 7.3.1 and 9.8 define GMT as a keyword token https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS 700101 000000 gmt\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS six-digit 99 maps to previous century",
                    reference: "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 991231 235959 GMT\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS same future date before cutoff still has results",
                    reference: "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 99991231 235958 GMT\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS empty list after explicit future timestamp",
                    reference: "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 99991231 235959 GMT\r\n",
                    expected: NEWGROUPS_EMPTY_RESPONSE,
                },
            ])
            .await;
        }

        #[test]
        fn rfc3977_compliance_short_date_century_mapping_matrix() {
            // RFC 3977 section 7.3.2 maps six-digit dates to the current
            // century when yy is <= the current year, and the previous
            // century otherwise:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2
            assert_eq!(normalized_nntp_date_key(b"991231", 2026), Some(19991231));
            assert_eq!(normalized_nntp_date_key(b"260101", 2026), Some(20260101));
            assert_eq!(normalized_nntp_date_key(b"270101", 2026), Some(19270101));
            assert_eq!(normalized_nntp_date_key(b"20260101", 2026), Some(20260101));
            assert_eq!(
                normalized_nntp_datetime_key(b"991231", b"235959", 2026),
                Some(19991231235959)
            );
            assert_eq!(
                normalized_nntp_datetime_key(b"99991231", b"235959", 2026),
                Some(99991231235959)
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_overview_group_scoped_selectors_before_group_return_412() {
            // RFC 3977 sections 8.3.2 and 8.5.2 define numeric and range
            // overview/header selectors against the currently selected group:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "OVER numeric selector before GROUP",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"OVER 1\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "OVER current article before GROUP",
                    reference: "RFC 3977 sections 8.3.1 and 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.1",
                    input: b"OVER\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "OVER range selector before GROUP",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"OVER 1-3\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "XOVER range selector before GROUP",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"XOVER 1-3\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR numeric selector before GROUP",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Subject 1\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR current article before GROUP",
                    reference: "RFC 3977 sections 8.5.1 and 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                    input: b"HDR Subject\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR range selector before GROUP",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Subject 1-3\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR range selector before GROUP",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Subject 1-3\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR current article before GROUP",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Subject\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_subject_omits_header_name_from_values() {
            // RFC 3977 section 8.5 returns the requested header metadata value,
            // not a repeated "Header-Name:" prefix in each result line:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5
            let input = b"GROUP alt.test\r\nHDR Subject 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                text.contains("\r\n225 ") && !text.contains(" Subject:"),
                "RFC 3977 HDR Subject should return header values without field names, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_message_id_returns_valid_message_id_values() {
            // RFC 3977 section 8.5 returns the requested header metadata. When
            // Message-ID is requested, each value should use the message-id grammar:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5
            let input = b"GROUP alt.test\r\nHDR Message-ID 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                text.ends_with("\r\n225 headers follow\r\n1 <one@example.com>\r\n.\r\n"),
                "RFC 3977 HDR Message-ID should return valid selected message-id values, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_unsupported_fields_return_503() {
            // RFC 3977 section 8.5.2 permits a server to restrict HDR to a
            // limited field set. When it does, unsupported valid fields must
            // return 503 instead of successful empty or fabricated results:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "HDR unsupported header field",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Content-Type 1\r\n",
                    expected: b"503 HDR field unavailable\r\n",
                },
                ServerResponseCase {
                    name: "HDR unsupported metadata field",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR :unknown 1\r\n",
                    expected: b"503 HDR field unavailable\r\n",
                },
                ServerResponseCase {
                    name: "XHDR unsupported header field",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Content-Type 1\r\n",
                    expected: b"503 HDR field unavailable\r\n",
                },
                ServerResponseCase {
                    name: "XHDR unsupported metadata field",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR :unknown 1\r\n",
                    expected: b"503 HDR field unavailable\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_hdr_metadata_fields_return_metadata_values() {
            // RFC 3977 sections 8.1, 8.4, and 8.5 distinguish calculated
            // metadata items such as :bytes and :lines from header fields.
            // HDR must return the calculated metadata value, not a Subject
            // fixture or any header text:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.1
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "HDR :bytes numeric selector",
                    reference: "RFC 3977 section 8.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.1.1",
                    input: b"GROUP alt.test\r\nHDR :bytes 1\r\n",
                    expected: HDR_BYTES_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR :lines numeric selector",
                    reference: "RFC 3977 section 8.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.1.2",
                    input: b"GROUP alt.test\r\nHDR :lines 2\r\n",
                    expected: HDR_LINES_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR :bytes message-id selector",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR :bytes <one@example.com>\r\n",
                    expected: HDR_BYTES_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR :lines open range selector",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR :lines 2-\r\n",
                    expected: HDR_LINES_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR :bytes numeric selector",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR :bytes 1\r\n",
                    expected: XHDR_BYTES_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR :lines message-id selector",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR :lines <one@example.com>\r\n",
                    expected: XHDR_LINES_MESSAGE_ID_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_overview_and_header_numeric_selectors_filter_results() {
            // RFC 3977 sections 8.3.2 and 8.5.2 require overview and header
            // metadata responses to match the supplied article-number selector:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "OVER numeric selector 2",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER 2\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER numeric selector 2",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 2\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR numeric selector 1",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject 1\r\n",
                    expected: HDR_SUBJECT_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR numeric selector 2",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject 2\r\n",
                    expected: HDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR numeric selector 1",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject 1\r\n",
                    expected: XHDR_SUBJECT_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR numeric selector 2",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject 2\r\n",
                    expected: XHDR_SUBJECT_2_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_server_preserves_tab_separated_command_arguments() {
            // RFC 3977 section 3.1 defines command arguments as separated by WS,
            // and section 9.8 defines WS as SP / TAB. Stateful server handling
            // must therefore preserve arguments for TAB-separated valid commands:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
            // https://www.rfc-editor.org/rfc/rfc3977#section-9.8
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "GROUP tab argument selects requested group",
                    reference: "RFC 3977 sections 3.1 and 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP\tcomp.lang.rust\r\n",
                    expected: GROUP_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP tab group and range filters selected group",
                    reference: "RFC 3977 sections 3.1 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP\talt.test\t2-\r\n",
                    expected: LISTGROUP_2_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST ACTIVE tab wildmat filters response",
                    reference: "RFC 3977 sections 3.1 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST\tACTIVE\tcomp.lang.*\r\n",
                    expected: LIST_ACTIVE_COMP_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR tab selector filters response",
                    reference: "RFC 3977 sections 3.1 and 8.5.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                    input: b"GROUP\talt.test\r\nHDR\tSubject\t2\r\n",
                    expected: HDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS tab wildmat filters response",
                    reference: "RFC 3977 sections 3.1 and 7.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.4",
                    input: b"NEWNEWS\tcomp.lang.*\t19700101\t000000\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_overview_and_header_range_selectors_filter_results() {
            // RFC 3977 sections 8.3.2 and 8.5.2 apply article-range selectors
            // to overview and header metadata. Ranges must include every
            // matching article row, and a lower bound of 2 must not return
            // article 1 rows, while open ranges must include all following
            // articles:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "OVER range selector 1-2 returns both article rows",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER 1-2\r\n",
                    expected: OVER_RANGE_RESPONSE,
                },
                ServerResponseCase {
                    name: "OVER open range selector 1- returns all article rows",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER 1-\r\n",
                    expected: OVER_ALL_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER open range selector 1- returns all article rows",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 1-\r\n",
                    expected: OVER_ALL_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER range selector 1-2 returns both article rows",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 1-2\r\n",
                    expected: OVER_RANGE_RESPONSE,
                },
                ServerResponseCase {
                    name: "OVER open range selector 2- returns article suffix",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER 2-\r\n",
                    expected: OVER_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER open range selector 2- returns article suffix",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 2-\r\n",
                    expected: OVER_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Subject open range selector 2-",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject 2-\r\n",
                    expected: HDR_SUBJECT_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Message-ID open range selector 2-",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Message-ID 2-\r\n",
                    expected: HDR_MESSAGE_ID_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR From open range selector 2-",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR From 2-\r\n",
                    expected: HDR_FROM_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Date open range selector 2-",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Date 2-\r\n",
                    expected: HDR_DATE_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR References open range selector 2-",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR References 2-\r\n",
                    expected: HDR_REFERENCES_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Subject open range selector 2-",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject 2-\r\n",
                    expected: XHDR_SUBJECT_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Message-ID open range selector 2-",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Message-ID 2-\r\n",
                    expected: XHDR_MESSAGE_ID_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR From open range selector 2-",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR From 2-\r\n",
                    expected: XHDR_FROM_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Date open range selector 2-",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Date 2-\r\n",
                    expected: XHDR_DATE_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR References open range selector 2-",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR References 2-\r\n",
                    expected: XHDR_REFERENCES_2_PLUS_RESPONSE,
                },
                ServerResponseCase {
                    name: "OVER empty range returns 423",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER 4-5\r\n",
                    expected: b"423 no articles in that range\r\n",
                },
                ServerResponseCase {
                    name: "OVER reversed range returns 423",
                    reference: "RFC 3977 sections 6.1.2 and 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP alt.test\r\nOVER 3-1\r\n",
                    expected: b"423 no articles in that range\r\n",
                },
                ServerResponseCase {
                    name: "XOVER empty range returns 420",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 4-\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
                ServerResponseCase {
                    name: "XOVER reversed range returns 420",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nXOVER 3-1\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR Subject empty range returns 423",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject 4-5\r\n",
                    expected: b"423 no articles in that range\r\n",
                },
                ServerResponseCase {
                    name: "HDR Subject reversed range returns 423",
                    reference: "RFC 3977 sections 6.1.2 and 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP alt.test\r\nHDR Subject 3-1\r\n",
                    expected: b"423 no articles in that range\r\n",
                },
                ServerResponseCase {
                    name: "HDR metadata empty range returns 423",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR :bytes 4-\r\n",
                    expected: b"423 no articles in that range\r\n",
                },
                ServerResponseCase {
                    name: "XHDR Subject empty range returns 420",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject 4-5\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR Subject reversed range returns 420",
                    reference: "RFC 3977 section 6.1.2 and RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"GROUP alt.test\r\nXHDR Subject 3-1\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR metadata empty range returns 420",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR :lines 4-\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR Subject missing article number returns 420",
                    reference: "RFC 2980 section 2.6 treats an article number as a range form https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject 4\r\n",
                    expected: b"420 no article(s) selected\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_overview_and_header_message_id_selectors_use_zero_article_number()
         {
            // RFC 3977 sections 8.3.2 and 8.5.2 require message-id selectors
            // to return the selected article. When group membership is not
            // asserted, the article number is replaced with 0:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2
            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "OVER message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"OVER <one@example.com>\r\n",
                    expected: OVER_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Subject message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Subject <one@example.com>\r\n",
                    expected: HDR_SUBJECT_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Message-ID message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Message-ID <one@example.com>\r\n",
                    expected: HDR_MESSAGE_ID_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR From message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR From <one@example.com>\r\n",
                    expected: HDR_FROM_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Date message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Date <one@example.com>\r\n",
                    expected: HDR_DATE_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR References message-id selector uses article number 0",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR References <one@example.com>\r\n",
                    expected: HDR_REFERENCES_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Subject message-id selector uses message-id row key",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Subject <one@example.com>\r\n",
                    expected: XHDR_SUBJECT_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Message-ID message-id selector uses message-id row key",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Message-ID <one@example.com>\r\n",
                    expected: XHDR_MESSAGE_ID_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR From message-id selector uses message-id row key",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR From <one@example.com>\r\n",
                    expected: XHDR_FROM_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Date message-id selector uses message-id row key",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Date <one@example.com>\r\n",
                    expected: XHDR_DATE_MESSAGE_ID_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR References message-id selector uses message-id row key",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR References <one@example.com>\r\n",
                    expected: XHDR_REFERENCES_MESSAGE_ID_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc2980_compliance_xhdr_subject_returns_subject_values_not_message_ids() {
            // RFC 2980 section 2.6 returns values for the requested header.
            // XHDR Subject must not return Message-ID-shaped values:
            // https://www.rfc-editor.org/rfc/rfc2980#section-2.6
            let input = b"GROUP alt.test\r\nXHDR Subject 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                text.contains("\r\n221 ")
                    && text.contains("1 example one\r\n")
                    && !text.contains("<one@example"),
                "RFC 2980 XHDR Subject should return subject values, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc2980_compliance_xhdr_message_id_returns_valid_message_id_values() {
            // RFC 2980 section 2.6 returns values for the requested header.
            // Message-ID values should still satisfy the RFC 3977 message-id grammar:
            // https://www.rfc-editor.org/rfc/rfc2980#section-2.6
            let input = b"GROUP alt.test\r\nXHDR Message-ID 1\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            let text = String::from_utf8_lossy(without_greeting(&output));
            assert!(
                text.contains("\r\n221 ")
                    && text.contains("1 <one@example.com>\r\n")
                    && !text.contains("2 <two@example.com>\r\n"),
                "RFC 2980 XHDR Message-ID should return valid selected message-id values, got {text:?}"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_overview_fmt_with_arguments_returns_501() {
            // RFC 3977 section 8.4 defines LIST OVERVIEW.FMT without arguments:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.4
            let input = b"LIST OVERVIEW.FMT extra\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_headers_invalid_argument_returns_501() {
            // RFC 3977 section 8.6.1 only permits the MSGID and RANGE
            // arguments for LIST HEADERS:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.6
            let input = b"LIST HEADERS Subject\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_single_response(input, b"501 command syntax error\r\n", &output, "RFC 3977");
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_headers_accepts_msgid_and_range_arguments() {
            // RFC 3977 section 8.6.1 defines LIST HEADERS [MSGID|RANGE].
            // Section 8.6.2 says servers that do not vary HDR fields by form
            // must ignore either argument and return the same results:
            // https://www.rfc-editor.org/rfc/rfc3977#section-8.6
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "LIST HEADERS MSGID accepted",
                    reference: "RFC 3977 section 8.6.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.6.1",
                    input: b"LIST HEADERS MSGID\r\n",
                    expected: LIST_HEADERS_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST HEADERS RANGE accepted",
                    reference: "RFC 3977 section 8.6.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.6.1",
                    input: b"LIST HEADERS RANGE\r\n",
                    expected: LIST_HEADERS_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST HEADERS lower-case MSGID accepted",
                    reference: "RFC 3977 section 9.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.1",
                    input: b"LIST HEADERS msgid\r\n",
                    expected: LIST_HEADERS_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_list_distrib_pats_response_and_syntax_matrix() {
            // RFC 3977 section 9.6 defines LIST DISTRIB.PATS content as
            // priority:wildmat:distribution lines, and section 7.6.5 defines
            // the command without arguments:
            // https://www.rfc-editor.org/rfc/rfc3977#section-7.6.5
            // https://www.rfc-editor.org/rfc/rfc3977#section-9.6
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "LIST DISTRIB.PATS returns priority wildmat distribution triples",
                    reference: "RFC 3977 section 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                    input: b"LIST DISTRIB.PATS\r\n",
                    expected: LIST_DISTRIB_PATS_RESPONSE,
                },
                ServerResponseCase {
                    name: "LIST DISTRIB.PATS rejects arguments",
                    reference: "RFC 3977 section 7.6.5 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.5",
                    input: b"LIST DISTRIB.PATS world\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_too_long_command_line_returns_501() {
            // RFC 3977 section 3.1 limits command lines to 512 octets including
            // CRLF and separately limits command arguments to 497 octets. An
            // overlong command should get a 501 response, not a silent close:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
            let mut overlong_line = b"DATE ".to_vec();
            overlong_line.extend(std::iter::repeat_n(
                b'x',
                protocol::MAX_INITIAL_RESPONSE_LINE_BYTES + 1,
            ));
            overlong_line.extend_from_slice(b"\r\n");

            let mut overlong_args = b"HDR ".to_vec();
            overlong_args.extend(std::iter::repeat_n(
                b'X',
                protocol::MAX_COMMAND_ARGUMENT_BYTES + 1,
            ));
            overlong_args.extend_from_slice(b"\r\n");

            for (name, input) in [
                ("overlong command line", overlong_line),
                ("overlong argument portion", overlong_args),
            ] {
                let (output, error) =
                    run_session_with_input_allowing_server_error(test_config(), &input).await;
                assert!(
                    error.is_none()
                        && without_greeting(&output) == b"501 command line too long\r\n",
                    "{name}: RFC 3977 overlong command should produce a 501 response, got error {:?} and output {:?}",
                    error,
                    String::from_utf8_lossy(&output)
                );
            }
        }

        #[tokio::test]
        async fn rfc3977_compliance_bare_lf_command_line_returns_501_and_recovers() {
            // RFC 3977 section 3.1 requires command lines to end in CRLF. A bare
            // LF must be rejected as syntax and must not be recovered as DATE:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
            let input = b"DATE\nQUIT\r\n";
            let (output, error) =
                run_session_with_input_allowing_server_error(test_config(), input).await;
            assert!(
                error.is_none()
                    && without_greeting(&output)
                        == b"501 command syntax error\r\n205 closing connection\r\n",
                "RFC 3977 bare-LF command line should be rejected before QUIT, got error {:?} and output {:?}",
                error,
                String::from_utf8_lossy(&output)
            );
        }

        #[test]
        fn rfc3977_compliance_article_parser_rejects_stat_multiline_terminator() {
            // RFC 3977 section 6.2.4 defines STAT as a single-line response
            // with no multi-line data block:
            // https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4
            assert!(Article::parse(b"223 1 <stat@test> article exists\r\n.\r\n").is_err());
        }

        #[test]
        fn rfc3977_compliance_request_line_accepts_rfc_ws_and_eol_matrix() {
            assert_red_request_line_known_cases(&[
                (
                    "GROUP accepts TAB as WS separator",
                    b"GROUP\talt.test\r\n",
                    RequestKind::Group,
                    "RFC 3977 sections 9.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                ),
                (
                    "LIST accepts TAB before subcommand",
                    b"LIST\tACTIVE\r\n",
                    RequestKind::ListActive,
                    "RFC 3977 sections 7.6 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                ),
                (
                    "AUTHINFO accepts TAB between subcommand and value",
                    b"AUTHINFO USER\tbench\r\n",
                    RequestKind::AuthInfoUser,
                    "RFC 4643 section 2 and RFC 3977 section 9.2 https://www.rfc-editor.org/rfc/rfc4643#section-2",
                ),
                (
                    "AUTHINFO USER accepts space inside username",
                    b"AUTHINFO USER bench user\r\n",
                    RequestKind::AuthInfoUser,
                    "RFC 4643 sections 2.3 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                ),
                (
                    "AUTHINFO PASS accepts tab inside password",
                    b"AUTHINFO PASS bench\tpass\r\n",
                    RequestKind::AuthInfoPass,
                    "RFC 4643 sections 2.3 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                ),
                (
                    "AUTHINFO USER accepts byte-oriented B-CHAR value",
                    b"AUTHINFO USER bench\xffuser\r\n",
                    RequestKind::AuthInfoUser,
                    "RFC 4643 section 3.1 and RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                ),
                (
                    "DATE accepts trailing EOL whitespace",
                    b"DATE \t\r\n",
                    RequestKind::Date,
                    "RFC 3977 sections 9.2 and 9.8 define EOL as optional SP/TAB before CRLF https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                ),
                (
                    "GROUP accepts repeated SP separator and trailing EOL whitespace",
                    b"GROUP  alt.test \r\n",
                    RequestKind::Group,
                    "RFC 3977 sections 9.2 and 9.8 define WS as one or more SP/TAB and EOL as optional SP/TAB before CRLF https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                ),
                (
                    "NEWNEWS accepts repeated WS before time",
                    b"NEWNEWS * 20260101  000000 GMT\r\n",
                    RequestKind::NewNews,
                    "RFC 3977 sections 7.4.1 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                ),
            ]);
        }

        #[test]
        fn rfc3977_compliance_request_line_rejects_invalid_command_shapes_matrix() {
            assert_red_request_line_unknown_cases(&[
                (
                    "LAST argument",
                    b"LAST 1\r\n",
                    "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                ),
                (
                    "NEXT argument",
                    b"NEXT 1\r\n",
                    "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                ),
                (
                    "BODY extra argument",
                    b"BODY 1 2\r\n",
                    "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                ),
                (
                    "HEAD extra argument",
                    b"HEAD <one@test> extra\r\n",
                    "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                ),
                (
                    "STAT extra argument",
                    b"STAT 1 2\r\n",
                    "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                ),
                (
                    "IHAVE without message-id",
                    b"IHAVE\r\n",
                    "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                ),
                (
                    "CHECK without message-id",
                    b"CHECK\r\n",
                    "RFC 4644 section 2.3 https://www.rfc-editor.org/rfc/rfc4644#section-2.3",
                ),
                (
                    "TAKETHIS without message-id",
                    b"TAKETHIS\r\n",
                    "RFC 4644 section 2.4 https://www.rfc-editor.org/rfc/rfc4644#section-2.4",
                ),
                (
                    "LIST unknown keyword",
                    b"LIST FROBNICATE\r\n",
                    "RFC 3977 section 7.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6",
                ),
                (
                    "LIST ACTIVE extra argument",
                    b"LIST ACTIVE comp.* extra\r\n",
                    "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                ),
            ]);
        }

        #[test]
        fn rfc3977_compliance_request_line_length_limit_matrix() {
            // RFC 3977 section 3.1 limits command lines to 512 octets,
            // including the terminating CRLF, and command arguments to 497 octets:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
            let mut exact = b"CAPABILITIES ".to_vec();
            exact.extend(std::iter::repeat_n(
                b'A',
                protocol::MAX_COMMAND_ARGUMENT_BYTES,
            ));
            exact.extend_from_slice(crate::CRLF);
            assert_eq!(
                RequestLine::parse(&exact).kind(),
                RequestKind::Capabilities,
                "RFC 3977 permits command lines at the 512-octet boundary"
            );

            let mut overlong = exact;
            overlong.insert(
                protocol::MAX_INITIAL_RESPONSE_LINE_BYTES - crate::CRLF.len(),
                b' ',
            );
            assert_eq!(
                RequestLine::parse(&overlong).kind(),
                RequestKind::Unknown,
                "RFC 3977 command lines over 512 octets must not parse as valid commands"
            );

            let mut exact_args = b"HDR ".to_vec();
            exact_args.extend(std::iter::repeat_n(
                b'X',
                protocol::MAX_COMMAND_ARGUMENT_BYTES,
            ));
            exact_args.extend_from_slice(crate::CRLF);
            assert_eq!(
                RequestLine::parse(&exact_args).kind(),
                RequestKind::Hdr,
                "RFC 3977 permits command arguments at the 497-octet boundary"
            );

            let mut overlong_args = b"HDR ".to_vec();
            overlong_args.extend(std::iter::repeat_n(
                b'X',
                protocol::MAX_COMMAND_ARGUMENT_BYTES + 1,
            ));
            overlong_args.extend_from_slice(crate::CRLF);
            assert!(
                overlong_args.len() <= protocol::MAX_INITIAL_RESPONSE_LINE_BYTES,
                "test case must isolate the argument-length bound"
            );
            assert_eq!(
                RequestLine::parse(&overlong_args).kind(),
                RequestKind::Unknown,
                "RFC 3977 command arguments over 497 octets must not parse as valid commands"
            );

            let mut long_sasl = b"AUTHINFO SASL BENCH ".to_vec();
            long_sasl.extend(std::iter::repeat_n(b"QUJD".as_slice(), 130).flatten());
            long_sasl.extend_from_slice(crate::CRLF);
            assert!(long_sasl.len() > protocol::MAX_INITIAL_RESPONSE_LINE_BYTES);
            assert_eq!(
                RequestLine::parse(&long_sasl).kind(),
                RequestKind::AuthInfo,
                "RFC 4643 permits AUTHINFO SASL command lines over 512 octets"
            );
        }

        #[tokio::test]
        async fn rfc3977_compliance_server_selector_and_state_response_matrix() {
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "GROUP unknown group",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP no.such.group\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "BODY opaque missing message-id",
                    reference: "RFC 3977 sections 6.2.3 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"BODY <missing-at-sign>\r\n",
                    expected: b"430 no article with that message-id\r\n",
                },
                ServerResponseCase {
                    name: "HEAD missing message-id",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"HEAD <missing@nntpbench.local>\r\n",
                    expected: b"430 no article with that message-id\r\n",
                },
                ServerResponseCase {
                    name: "OVER missing message-id",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"OVER <missing@nntpbench.local>\r\n",
                    expected: b"430 no article with that message-id\r\n",
                },
                ServerResponseCase {
                    name: "ARTICLE current before GROUP",
                    reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                    input: b"ARTICLE\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HEAD current before GROUP",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"HEAD\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "BODY current before GROUP",
                    reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"BODY\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "STAT current before GROUP",
                    reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"STAT\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP current before GROUP",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP single numeric-looking argument before GROUP is a group name",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP 2-3\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "OVER current before GROUP",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"OVER\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HDR current before GROUP",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"HDR Subject\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "HEAD zero selector",
                    reference: "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"HEAD 0\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "STAT zero selector",
                    reference: "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"STAT 0\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "STAT leading-zero selector is numeric",
                    reference: "RFC 3977 sections 3.2.1 and 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"GROUP alt.test\r\nSTAT 0002\r\n",
                    expected: b"211 3 1 3 alt.test\r\n223 2 <article.2@nntpbench.local> article retrieved\r\n",
                },
                ServerResponseCase {
                    name: "XOVER current before GROUP",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"XOVER\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "XHDR current before GROUP",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Subject\r\n",
                    expected: b"412 no newsgroup selected\r\n",
                },
                ServerResponseCase {
                    name: "BODY extra argument",
                    reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"BODY 1 2\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "HEAD extra argument",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"HEAD 1 2\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "STAT extra argument",
                    reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"STAT 1 2\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "GROUP RFC wildmat-exact punctuation missing group",
                    reference: "RFC 3977 sections 6.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    input: b"GROUP alt:test/with@punct\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
            ])
            .await;

            assert_red_server_response_tail_cases(&[
                ServerResponseCase {
                    name: "ARTICLE missing numeric selector after GROUP",
                    reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                    input: b"GROUP alt.test\r\nARTICLE 999999\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "HEAD missing numeric selector after GROUP",
                    reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                    input: b"GROUP alt.test\r\nHEAD 999999\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "BODY missing numeric selector after GROUP",
                    reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                    input: b"GROUP alt.test\r\nBODY 999999\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "STAT missing numeric selector after GROUP",
                    reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                    input: b"GROUP alt.test\r\nSTAT 999999\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "HDR missing numeric selector after GROUP",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject 999999\r\n",
                    expected: b"423 no article with that number\r\n",
                },
                ServerResponseCase {
                    name: "OVER after GROUP uses first article",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nOVER\r\n",
                    expected: OVER_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR after GROUP uses first article",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Subject\r\n",
                    expected: HDR_SUBJECT_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR after GROUP uses first article",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Subject\r\n",
                    expected: XHDR_SUBJECT_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "MODE READER preserves selected group",
                    reference: "RFC 3977 section 5.3.2 says MODE READER on a READER server must not affect server state https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                    input: b"GROUP comp.lang.rust\r\nMODE READER\r\nLISTGROUP\r\n",
                    expected: b"201 posting not permitted\r\n211 1 1 1 comp.lang.rust\r\n1\r\n.\r\n",
                },
                ServerResponseCase {
                    name: "MODE READER preserves current article",
                    reference: "RFC 3977 section 5.3.2 says MODE READER on a READER server must not affect server state https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nMODE READER\r\nSTAT\r\n",
                    expected: b"201 posting not permitted\r\n223 2 <article.2@nntpbench.local> article retrieved\r\n",
                },
                ServerResponseCase {
                    name: "LIST preserves current article",
                    reference: "RFC 3977 section 7.6.1.2 says LIST must not change visible server state https://www.rfc-editor.org/rfc/rfc3977#section-7.6.1.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nLIST ACTIVE comp.lang.*\r\nSTAT\r\n",
                    expected: b"215 list of newsgroups follows\r\ncomp.lang.rust 0000000001 0000000001 y\r\n.\r\n223 2 <article.2@nntpbench.local> article retrieved\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP selects group and first current article",
                    reference: "RFC 3977 section 6.1.2 says LISTGROUP selects a newsgroup and returns its article numbers https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP comp.lang.rust\r\nSTAT\r\n",
                    expected: STAT_RESPONSE,
                },
                ServerResponseCase {
                    name: "LISTGROUP empty group selects group without current article",
                    reference: "RFC 3977 section 6.1.2 says LISTGROUP selects a newsgroup and returns its article numbers https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP empty.test\r\nSTAT\r\n",
                    expected: b"420 no current article selected\r\n",
                },
                ServerResponseCase {
                    name: "OVER current article follows ARTICLE 2",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nOVER\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "OVER current article follows ARTICLE 3",
                    reference: "RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nOVER\r\n",
                    expected: OVER_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER current article follows ARTICLE 2",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nXOVER\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER current article follows ARTICLE 3",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nXOVER\r\n",
                    expected: OVER_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "OVER current article follows NEXT navigation",
                    reference: "RFC 3977 sections 6.1.4 and 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                    input: b"GROUP alt.test\r\nNEXT\r\nOVER\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XOVER current article follows LAST navigation",
                    reference: "RFC 2980 section 2.8 and RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nLAST\r\nXOVER\r\n",
                    expected: OVER_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR current article follows ARTICLE 2",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nHDR Subject\r\n",
                    expected: HDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR current article follows ARTICLE 3",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nHDR Subject\r\n",
                    expected: HDR_SUBJECT_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR From uses selected header field",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR From 1\r\n",
                    expected: HDR_FROM_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR Date uses selected header field",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR Date 3\r\n",
                    expected: HDR_DATE_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR References uses selected header field",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nHDR References 2\r\n",
                    expected: HDR_REFERENCES_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR metadata current article follows ARTICLE 2",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nHDR :bytes\r\n",
                    expected: HDR_BYTES_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR metadata current article follows ARTICLE 3",
                    reference: "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nHDR :bytes\r\n",
                    expected: HDR_BYTES_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "HDR current article follows NEXT navigation",
                    reference: "RFC 3977 sections 6.1.4 and 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                    input: b"GROUP alt.test\r\nNEXT\r\nHDR Subject\r\n",
                    expected: HDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR current article follows ARTICLE 2",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nXHDR Subject\r\n",
                    expected: XHDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR current article follows ARTICLE 3",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nXHDR Subject\r\n",
                    expected: XHDR_SUBJECT_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR current article follows LAST navigation",
                    reference: "RFC 2980 section 2.6 and RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nLAST\r\nXHDR Subject\r\n",
                    expected: XHDR_SUBJECT_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR From uses selected header field",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR From 1\r\n",
                    expected: XHDR_FROM_1_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR Date uses selected header field",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR Date 2\r\n",
                    expected: XHDR_DATE_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR References uses selected header field",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nXHDR References 3\r\n",
                    expected: XHDR_REFERENCES_3_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR metadata current article follows ARTICLE 2",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nARTICLE 2\r\nXHDR :bytes\r\n",
                    expected: XHDR_BYTES_2_RESPONSE,
                },
                ServerResponseCase {
                    name: "XHDR metadata current article follows ARTICLE 3",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"GROUP alt.test\r\nARTICLE 3\r\nXHDR :bytes\r\n",
                    expected: XHDR_BYTES_3_RESPONSE,
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_server_list_and_discovery_syntax_matrix() {
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "DATE with argument",
                    reference: "RFC 3977 sections 7.1 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.1",
                    input: b"DATE now\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "MODE TRANSIT is invalid MODE syntax",
                    reference: "RFC 3977 section 5.3 https://www.rfc-editor.org/rfc/rfc3977#section-5.3",
                    input: b"MODE TRANSIT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "MODE READER extra argument",
                    reference: "RFC 3977 section 5.3 https://www.rfc-editor.org/rfc/rfc3977#section-5.3",
                    input: b"MODE READER extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "GROUP without name",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "HELP with argument",
                    reference: "RFC 3977 sections 7.2 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.2",
                    input: b"HELP verbose\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "QUIT with argument",
                    reference: "RFC 3977 sections 5.4 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-5.4",
                    input: b"QUIT now\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST unknown keyword",
                    reference: "RFC 3977 section 7.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6",
                    input: b"LIST FROBNICATE\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST ACTIVE extra argument",
                    reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                    input: b"LIST ACTIVE comp.* extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST ACTIVE.TIMES invalid wildmat",
                    reference: "RFC 3977 sections 4 and 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                    input: b"LIST ACTIVE.TIMES !\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST ACTIVE.TIMES rejects leading wildmat negation",
                    reference: "RFC 3977 sections 4.1 and 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    input: b"LIST ACTIVE.TIMES !alt.*\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS invalid wildmat",
                    reference: "RFC 3977 sections 4 and 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                    input: b"LIST NEWSGROUPS !\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LIST NEWSGROUPS rejects leading wildmat negation",
                    reference: "RFC 3977 sections 4.1 and 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    input: b"LIST NEWSGROUPS !alt.*\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects leading wildmat negation",
                    reference: "RFC 3977 sections 4.1 and 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    input: b"NEWNEWS !alt.* 20260101 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS without arguments",
                    reference: "RFC 3977 section 7.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS missing time",
                    reference: "RFC 3977 section 7.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS 20260101\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS invalid time",
                    reference: "RFC 3977 sections 7.3.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS 20260101 246060 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS invalid timezone",
                    reference: "RFC 3977 section 7.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    input: b"NEWGROUPS 20260101 000000 LOCAL\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS accepts leap second",
                    reference: "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260101 235960 GMT\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS accepts RFC bounded day without Gregorian validation",
                    reference: "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260431 000000 GMT\r\n",
                    expected: NEWGROUPS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWGROUPS rejects zero month",
                    reference: "RFC 3977 section 7.3.2 defines months 01-12 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260001 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS rejects zero day",
                    reference: "RFC 3977 section 7.3.2 defines days 01-31 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260100 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS rejects minute 60",
                    reference: "RFC 3977 section 7.3.2 defines minutes 00-59 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260101 006000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWGROUPS rejects second 61",
                    reference: "RFC 3977 section 7.3.2 defines seconds 00-60 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWGROUPS 20260101 000061 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS accepts RFC bounded day without Gregorian validation",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWNEWS comp.lang.* 20260230 000000 GMT\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS accepts omitted GMT flag",
                    reference: "RFC 3977 section 7.4.1 defines GMT as optional https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS alt.* 700101 000000\r\n",
                    expected: NEWNEWS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS accepts lowercase GMT token",
                    reference: "RFC 3977 sections 7.4.1 and 9.8 define GMT as a keyword token https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS alt.* 700101 000000 gmt\r\n",
                    expected: NEWNEWS_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects unsupported distribution argument",
                    reference: "RFC 3977 section 7.4.1 does not define a distribution argument https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS alt.* 700101 000000 GMT local\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS invalid date",
                    reference: "RFC 3977 sections 7.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260132 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS invalid time",
                    reference: "RFC 3977 sections 7.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260101 246060 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects zero month",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.1 define months 01-12 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260001 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects zero day",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.1 define days 01-31 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260100 000000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects minute 60",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.1 define minutes 00-59 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260101 006000 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS rejects second 61",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.1 define seconds 00-60 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260101 000061 GMT\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS accepts leap second",
                    reference: "RFC 3977 sections 7.3.2 and 7.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                    input: b"NEWNEWS comp.lang.* 20260101 235960 GMT\r\n",
                    expected: NEWNEWS_EMPTY_RESPONSE,
                },
                ServerResponseCase {
                    name: "NEWNEWS invalid timezone",
                    reference: "RFC 3977 section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260101 000000 LOCAL\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEWNEWS missing time",
                    reference: "RFC 3977 section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    input: b"NEWNEWS comp.lang.* 20260101\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LAST with argument",
                    reference: "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                    input: b"LAST 1\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "NEXT with argument",
                    reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                    input: b"NEXT 1\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "GROUP invalid name",
                    reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                    input: b"GROUP alt.*\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP invalid name",
                    reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt.*\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP hyphenated unknown group name",
                    reference: "RFC 3977 sections 6.1.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP alt-test\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "LISTGROUP zero-like group name",
                    reference: "RFC 3977 sections 6.1.2 and 9.8 define the first argument as a newsgroup-name https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                    input: b"LISTGROUP 0\r\n",
                    expected: b"411 no such newsgroup\r\n",
                },
                ServerResponseCase {
                    name: "XOVER zero range",
                    reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    input: b"XOVER 0\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "XHDR invalid header name",
                    reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    input: b"XHDR Subject: 1\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc3977_compliance_server_post_auth_and_streaming_syntax_matrix() {
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "POST with argument",
                    reference: "RFC 3977 section 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                    input: b"POST extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE without message-id",
                    reference: "RFC 3977 section 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"IHAVE\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "IHAVE invalid message-id",
                    reference: "RFC 3977 sections 6.3.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                    input: b"IHAVE not-a-message-id\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CHECK without message-id",
                    reference: "RFC 4644 section 2.3 https://www.rfc-editor.org/rfc/rfc4644#section-2.3",
                    input: b"CHECK\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "CHECK invalid message-id",
                    reference: "RFC 4644 section 2.3 https://www.rfc-editor.org/rfc/rfc4644#section-2.3",
                    input: b"CHECK not-a-message-id\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "TAKETHIS without message-id",
                    reference: "RFC 4644 section 2.4 https://www.rfc-editor.org/rfc/rfc4644#section-2.4",
                    input: b"TAKETHIS\r\n.\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "TAKETHIS invalid message-id",
                    reference: "RFC 4644 section 2.4 https://www.rfc-editor.org/rfc/rfc4644#section-2.4",
                    input: b"TAKETHIS not-a-message-id\r\nHeader: value\r\n\r\nbody\r\n.\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO unknown subcommand",
                    reference: "RFC 4643 sections 2.1 and 2.2 https://www.rfc-editor.org/rfc/rfc4643#section-2",
                    input: b"AUTHINFO FROBNICATE bench\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO USER without value",
                    reference: "RFC 4643 section 2.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.1",
                    input: b"AUTHINFO USER\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO PASS without value",
                    reference: "RFC 4643 section 2.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.1",
                    input: b"AUTHINFO PASS\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO SASL without mechanism",
                    reference: "RFC 4643 section 2.2 https://www.rfc-editor.org/rfc/rfc4643#section-2.2",
                    input: b"AUTHINFO SASL\r\n",
                    expected: b"501 command syntax error\r\n",
                },
                ServerResponseCase {
                    name: "STARTTLS with argument",
                    reference: "RFC 4642 section 2.2 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                    input: b"STARTTLS extra\r\n",
                    expected: b"501 command syntax error\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4643_compliance_authinfo_user_pass_accept_b_char_values() {
            assert_red_server_response_cases(&[
                ServerResponseCase {
                    name: "AUTHINFO USER value with space",
                    reference: "RFC 4643 sections 2.3 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                    input: b"AUTHINFO USER bench user\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO PASS value with tab",
                    reference: "RFC 4643 sections 2.3 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                    input: b"AUTHINFO PASS bench\tpass\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n",
                },
                ServerResponseCase {
                    name: "AUTHINFO USER non-UTF-8 B-CHAR value",
                    reference: "RFC 4643 section 3.1 and RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                    input: b"AUTHINFO USER bench\xffuser\r\n",
                    expected: b"483 command unavailable until TLS has been negotiated\r\n",
                },
            ])
            .await;
        }

        #[tokio::test]
        async fn rfc4642_compliance_starttls_with_buffered_plaintext_still_returns_502() {
            // RFC 4642 section 2.2 requires a 382 response to begin actual TLS
            // negotiation. A server without TLS support must not emit 382 just
            // because another plaintext command is already buffered:
            // https://www.rfc-editor.org/rfc/rfc4642#section-2.2
            let input = b"STARTTLS\r\nQUIT\r\n";
            let (output, _) = run_session_with_input(test_config(), input).await;
            assert_eq!(
                without_greeting(&output),
                b"502 command unavailable\r\n205 closing connection\r\n",
                "RFC 4642 unavailable STARTTLS must not emit 382 without TLS support"
            );
        }

        mod value_validation {
            use super::*;

            #[test]
            fn rfc3977_compliance_value_validation_matrix() {
                assert!(
                    [
                        (
                            "message-id accepts opaque local-only text",
                            MessageId::from_borrowed("<local-only>").is_ok(),
                        ),
                        (
                            "message-id accepts empty left side in opaque text",
                            MessageId::from_borrowed("<@example.com>").is_ok(),
                        ),
                        (
                            "message-id accepts empty right side in opaque text",
                            MessageId::from_borrowed("<local@>").is_ok(),
                        ),
                        (
                            "message-id accepts multiple @ signs as opaque text",
                            MessageId::from_borrowed("<local@@example.com>").is_ok(),
                        ),
                        (
                            "message-id accepts repeated dots as opaque text",
                            MessageId::from_borrowed("<local@example..com>").is_ok(),
                        ),
                        (
                            "wrapped message-id accepts opaque unbracketed value",
                            MessageId::from_str_or_wrap("@example.com").is_ok(),
                        ),
                        (
                            "group name accepts colon from wildmat-exact",
                            GroupName::from_borrowed("alt:test").is_ok(),
                        ),
                        (
                            "group name accepts slash from wildmat-exact",
                            GroupName::from_borrowed("alt/test").is_ok(),
                        ),
                        (
                            "group name accepts @ from wildmat-exact",
                            GroupName::from_borrowed("alt@test").is_ok(),
                        ),
                        (
                            "group name accepts angle brackets from wildmat-exact",
                            GroupName::from_borrowed("alt<test>").is_ok(),
                        ),
                        (
                            "group name accepts dot edge cases from wildmat-exact",
                            GroupName::from_borrowed(".alt..test.").is_ok(),
                        ),
                    ]
                    .iter()
                    .all(|(_, accepted)| *accepted),
                    "RFC 3977 sections 3.6, 4.1, and 9.8 define message-id and newsgroup-name ABNF"
                );
                assert_red_invalid_values(&[
                    (
                        "message-id rejects empty body",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        MessageId::from_borrowed("<>").is_err(),
                    ),
                    (
                        "message-id rejects spaces",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        MessageId::from_borrowed("<local id>").is_err(),
                    ),
                    (
                        "message-id rejects > inside body",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        MessageId::from_borrowed("<local>id>").is_err(),
                    ),
                    (
                        "message-id rejects non-ASCII",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        MessageId::from_borrowed("<caf\u{e9}>").is_err(),
                    ),
                    (
                        "wrapped message-id rejects empty unbracketed value",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        MessageId::from_str_or_wrap("").is_err(),
                    ),
                    (
                        "HDR metadata name accepts leading colon",
                        "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                        HeaderName::from_borrowed(":bytes").is_ok(),
                    ),
                    (
                        "HDR header-name accepts A-NOTCOLON punctuation",
                        "RFC 3977 sections 8.5.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        HeaderName::from_borrowed("X_Trace/Path").is_ok(),
                    ),
                    (
                        "HDR header-name rejects colon suffix",
                        "RFC 3977 sections 8.5.1 and 9.8 define header-name as A-NOTCOLON characters https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        HeaderName::from_borrowed("Subject:").is_err(),
                    ),
                    (
                        "HDR metadata name rejects bare colon",
                        "RFC 3977 section 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                        HeaderName::from_borrowed(":").is_err(),
                    ),
                    (
                        "group name rejects comma separator",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        GroupName::from_borrowed("alt.test,comp.test").is_err(),
                    ),
                    (
                        "group name rejects !",
                        "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        GroupName::from_borrowed("alt!test").is_err(),
                    ),
                    (
                        "group name rejects wildcard *",
                        "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        GroupName::from_borrowed("alt*test").is_err(),
                    ),
                    (
                        "group name rejects wildcard ?",
                        "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        GroupName::from_borrowed("alt?test").is_err(),
                    ),
                    (
                        "group name rejects UTF-8 BOM",
                        "RFC 3977 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        GroupName::from_borrowed("alt.\u{feff}test").is_err(),
                    ),
                    (
                        "article selector rejects zero",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("0").is_err(),
                    ),
                    (
                        "article reference selector accepts leading-zero number",
                        "RFC 3977 sections 3.2.1 and 3.6 https://www.rfc-editor.org/rfc/rfc3977#section-3.6",
                        ArticleRef::from_selector("0001").is_ok(),
                    ),
                    (
                        "article reference selector accepts RFC maximum with 16-digit leading-zero form",
                        "RFC 3977 section 6.1 permits leading zeroes but caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ArticleRef::from_selector("0000002147483647").is_ok(),
                    ),
                    (
                        "article reference selector rejects 17-digit token",
                        "RFC 3977 section 9.8 limits article-number to 16 digits https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleRef::from_selector("00000002147483647").is_err(),
                    ),
                    (
                        "article selector accepts leading-zero number",
                        "RFC 3977 sections 3.2.1 and 3.6 https://www.rfc-editor.org/rfc/rfc3977#section-3.6",
                        ArticleSelector::from_borrowed("0002").is_ok(),
                    ),
                    (
                        "article selector rejects zero range start",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("0-10").is_err(),
                    ),
                    (
                        "article selector rejects zero range end",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("1-0").is_err(),
                    ),
                    (
                        "article selector rejects invalid message-id shape",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("<bad id>").is_err(),
                    ),
                    (
                        "article selector rejects bare atom",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("not-a-selector").is_err(),
                    ),
                    (
                        "article selector accepts reversed range as empty",
                        "RFC 3977 sections 6.1.2, 8.3.2, and 8.5.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ArticleSelector::from_borrowed("10-1").is_ok(),
                    ),
                    (
                        "article selector accepts open-ended range",
                        "RFC 3977 sections 6.1.2, 8.3.2, and 8.5.2 define range = article-number '-' [article-number] https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ArticleSelector::from_borrowed("1-").is_ok(),
                    ),
                    (
                        "article selector accepts RFC maximum with 16-digit leading-zero form",
                        "RFC 3977 section 6.1 permits leading zeroes but caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ArticleSelector::from_borrowed("0000002147483647").is_ok(),
                    ),
                    (
                        "article selector accepts RFC maximum range endpoint",
                        "RFC 3977 section 6.1 permits article numbers up to 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ArticleSelector::from_borrowed("1-2147483647").is_ok(),
                    ),
                    (
                        "article selector rejects double hyphen range",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("1--10").is_err(),
                    ),
                    (
                        "article selector rejects open-start range",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("-10").is_err(),
                    ),
                    (
                        "article selector rejects over max article number",
                        "RFC 3977 section 6.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ArticleSelector::from_borrowed("2147483648").is_err(),
                    ),
                    (
                        "article selector rejects over max range endpoint",
                        "RFC 3977 section 6.1 caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ArticleSelector::from_borrowed("1-2147483648").is_err(),
                    ),
                    (
                        "article selector rejects 17-digit range endpoint",
                        "RFC 3977 section 9.8 limits article-number to 16 digits https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ArticleSelector::from_borrowed("1-00000002147483647").is_err(),
                    ),
                    (
                        "LISTGROUP range accepts open-ended range",
                        "RFC 3977 section 6.1.2 defines range = article-number '-' [article-number] https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ListGroupRange::from_borrowed("1-").is_ok(),
                    ),
                    (
                        "LISTGROUP range accepts reversed range as empty",
                        "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ListGroupRange::from_borrowed("10-1").is_ok(),
                    ),
                    (
                        "LISTGROUP range accepts leading-zero number",
                        "RFC 3977 sections 3.2.1 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ListGroupRange::from_borrowed("0001").is_ok(),
                    ),
                    (
                        "LISTGROUP range accepts leading-zero endpoint",
                        "RFC 3977 sections 3.2.1 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        ListGroupRange::from_borrowed("1-0002").is_ok(),
                    ),
                    (
                        "LISTGROUP range accepts RFC maximum with 16-digit leading-zero form",
                        "RFC 3977 sections 6.1 and 6.1.2 permit leading zeroes but cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ListGroupRange::from_borrowed("0000002147483647").is_ok(),
                    ),
                    (
                        "LISTGROUP range rejects zero start",
                        "RFC 3977 sections 3.6 and 6.1.2 require article-number to be non-zero https://www.rfc-editor.org/rfc/rfc3977#section-3.6",
                        ListGroupRange::from_borrowed("0-10").is_err(),
                    ),
                    (
                        "LISTGROUP range rejects zero endpoint",
                        "RFC 3977 sections 3.6 and 6.1.2 require article-number to be non-zero https://www.rfc-editor.org/rfc/rfc3977#section-3.6",
                        ListGroupRange::from_borrowed("1-0").is_err(),
                    ),
                    (
                        "LISTGROUP range rejects over max endpoint",
                        "RFC 3977 section 6.1 caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        ListGroupRange::from_borrowed("1-2147483648").is_err(),
                    ),
                    (
                        "LISTGROUP range rejects 17-digit article number",
                        "RFC 3977 section 9.8 limits article-number to 16 digits https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        ListGroupRange::from_borrowed("00000002147483647").is_err(),
                    ),
                    (
                        "date accepts earliest RFC 3977 four-digit year",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("19000101").is_ok(),
                    ),
                    (
                        "date accepts far-future RFC 3977 four-digit year",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("99991231").is_ok(),
                    ),
                    (
                        "date rejects pre-1900 four-digit year",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("18991231").is_err(),
                    ),
                    (
                        "date rejects zero four-digit year",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("00010101").is_err(),
                    ),
                    (
                        "date accepts February 30 because RFC 3977 bounds dd only to 01-31",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("20260230").is_ok(),
                    ),
                    (
                        "date accepts April 31 because RFC 3977 bounds dd only to 01-31",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("20260431").is_ok(),
                    ),
                    (
                        "date accepts non-leap February 29 because RFC 3977 bounds dd only to 01-31",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("20230229").is_ok(),
                    ),
                    (
                        "short date accepts non-leap February 29 because RFC 3977 bounds dd only to 01-31",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("230229").is_ok(),
                    ),
                    (
                        "date accepts November 31 because RFC 3977 bounds dd only to 01-31",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("20261131").is_ok(),
                    ),
                    (
                        "date rejects day above RFC 3977 range",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpDate::from_borrowed("20260132").is_err(),
                    ),
                    (
                        "time accepts leap second before midnight",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpTime::from_borrowed("235960").is_ok(),
                    ),
                    (
                        "time accepts leap second",
                        "RFC 3977 section 7.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        NntpTime::from_borrowed("000060").is_ok(),
                    ),
                    (
                        "wildmat rejects leading ! before first pattern",
                        "RFC 3977 section 4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("!alt.test").is_err(),
                    ),
                    (
                        "wildmat rejects ! outside negation marker",
                        "RFC 3977 section 4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt!test").is_err(),
                    ),
                    (
                        "wildmat rejects [",
                        "RFC 3977 section 4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt[test").is_err(),
                    ),
                    (
                        "wildmat rejects \\",
                        "RFC 3977 section 4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed(r"alt\test").is_err(),
                    ),
                    (
                        "wildmat rejects ]",
                        "RFC 3977 section 4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt]test").is_err(),
                    ),
                    (
                        "wildmat rejects UTF-8 BOM",
                        "RFC 3977 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        Wildmat::from_borrowed("comp.\u{feff}*").is_err(),
                    ),
                    (
                        "wildmat accepts ! as comma pattern negation marker",
                        "RFC 3977 sections 4.1 and 4.2 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt.*,!alt.test").is_ok(),
                    ),
                    (
                        "wildmat rejects empty first pattern",
                        "RFC 3977 section 4.1 defines wildmat as one or more wildmat-pattern values https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed(",alt.*").is_err(),
                    ),
                    (
                        "wildmat rejects trailing empty pattern",
                        "RFC 3977 section 4.1 defines wildmat-pattern as one or more wildmat-item values https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt.*,").is_err(),
                    ),
                    (
                        "wildmat rejects empty negated pattern",
                        "RFC 3977 section 4.1 requires a pattern after the comma negation marker https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt.*,!").is_err(),
                    ),
                    (
                        "wildmat rejects adjacent comma empty pattern",
                        "RFC 3977 section 4.1 requires each comma-separated pattern to be non-empty https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("alt.*,,comp.*").is_err(),
                    ),
                    (
                        "wildmat accepts UTF-8 non-ASCII exact text",
                        "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        Wildmat::from_borrowed("comp.lang.rust.é").is_ok(),
                    ),
                    (
                        "AUTHINFO USER value accepts non-UTF-8 B-CHAR bytes",
                        "RFC 4643 sections 2.3.1 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                        AuthInfoValue::from_borrowed_bytes(b"bench\xffuser").is_ok(),
                    ),
                    (
                        "AUTHINFO PASS request accepts non-UTF-8 B-CHAR bytes",
                        "RFC 4643 sections 2.3.1 and 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                        Request::authinfo_pass_bytes(b"pass\xffword").is_ok(),
                    ),
                    (
                        "AUTHINFO USER byte value rejects NUL",
                        "RFC 4643 section 3.5 https://www.rfc-editor.org/rfc/rfc4643#section-3.5",
                        AuthInfoValue::from_borrowed_bytes(b"bench\0user").is_err(),
                    ),
                    (
                        "AUTHINFO PASS byte value rejects CR",
                        "RFC 4643 section 3.5 https://www.rfc-editor.org/rfc/rfc4643#section-3.5",
                        AuthInfoValue::from_borrowed_bytes(b"pass\rword").is_err(),
                    ),
                ]);
            }
        }

        mod request_line_grammar {
            use super::*;

            #[test]
            fn rfc3977_compliance_request_line_valid_ws_matrix() {
                assert_red_request_line_known_cases(&[
                    (
                        "GROUP tab separator",
                        b"GROUP\talt.test\r\n",
                        RequestKind::Group,
                        "RFC 3977 section 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "GROUP accepts wildmat-exact punctuation",
                        b"GROUP alt:test/with@punct\r\n",
                        RequestKind::Group,
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    ),
                    (
                        "BODY tab separator",
                        b"BODY\t1\r\n",
                        RequestKind::Body,
                        "RFC 3977 section 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "ARTICLE accepts RFC maximum with 16-digit leading-zero form",
                        b"ARTICLE 0000002147483647\r\n",
                        RequestKind::Article,
                        "RFC 3977 section 6.1 permits leading zeroes but caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    ),
                    (
                        "OVER accepts RFC maximum with 16-digit leading-zero form",
                        b"OVER 0000002147483647\r\n",
                        RequestKind::Over,
                        "RFC 3977 sections 6.1 and 8.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    ),
                    (
                        "LISTGROUP accepts RFC maximum with 16-digit leading-zero range",
                        b"LISTGROUP alt.test 0000002147483647\r\n",
                        RequestKind::ListGroup,
                        "RFC 3977 sections 6.1 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                    ),
                    (
                        "LIST tab separator",
                        b"LIST\tACTIVE\r\n",
                        RequestKind::ListActive,
                        "RFC 3977 sections 7.6 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "AUTHINFO tab separator",
                        b"AUTHINFO\tUSER bench\r\n",
                        RequestKind::AuthInfoUser,
                        "RFC 4643 section 2 and RFC 3977 section 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "AUTHINFO USER space in value",
                        b"AUTHINFO USER bench user\r\n",
                        RequestKind::AuthInfoUser,
                        "RFC 4643 section 3.1 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                    ),
                    (
                        "AUTHINFO PASS non-UTF-8 B-CHAR value",
                        b"AUTHINFO PASS pass\xffword\r\n",
                        RequestKind::AuthInfoPass,
                        "RFC 4643 section 3.1 and RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc4643#section-3.1",
                    ),
                    (
                        "HDR accepts A-NOTCOLON punctuation in header-name",
                        b"HDR X_Trace/Path 1\r\n",
                        RequestKind::Hdr,
                        "RFC 3977 sections 8.5.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    ),
                    (
                        "XHDR accepts A-NOTCOLON punctuation in header-name",
                        b"XHDR X_Trace/Path 1\r\n",
                        RequestKind::Xhdr,
                        "RFC 2980 section 2.6 and RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    ),
                    (
                        "DATE accepts trailing EOL whitespace",
                        b"DATE  \r\n",
                        RequestKind::Date,
                        "RFC 3977 sections 9.2 and 9.8 define EOL as optional SP/TAB before CRLF https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "GROUP accepts repeated WS and trailing EOL whitespace",
                        b"GROUP  alt.test \r\n",
                        RequestKind::Group,
                        "RFC 3977 sections 9.2 and 9.8 define WS as one or more SP/TAB and EOL as optional SP/TAB before CRLF https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "HEAD accepts repeated WS before selector",
                        b"HEAD  1\r\n",
                        RequestKind::Head,
                        "RFC 3977 sections 6.2.2 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "MODE accepts repeated WS before READER",
                        b"MODE  READER\r\n",
                        RequestKind::ModeReader,
                        "RFC 3977 sections 5.3 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                    (
                        "NEWNEWS accepts repeated WS before time",
                        b"NEWNEWS * 20260101  000000 GMT\r\n",
                        RequestKind::NewNews,
                        "RFC 3977 sections 7.4.1 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                    ),
                ]);
            }

            #[test]
            fn rfc3977_compliance_request_line_grammar_matrix() {
                assert_red_request_line_unknown_cases(&[
                    (
                        "ARTICLE extra argument",
                        b"ARTICLE <a@b> extra\r\n",
                        "RFC 3977 sections 6.2.1.1 and 9.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1.1",
                    ),
                    (
                        "ARTICLE zero selector",
                        b"ARTICLE 0\r\n",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    ),
                    (
                        "GROUP non-UTF-8 argument",
                        b"GROUP alt.\xff\r\n",
                        "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                    ),
                    (
                        "HDR non-UTF-8 header name",
                        b"HDR Subj\xffct 1\r\n",
                        "RFC 3977 sections 8.5.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                    ),
                    (
                        "NEWNEWS non-UTF-8 wildmat",
                        b"NEWNEWS alt.\xff 20260101 000000\r\n",
                        "RFC 3977 sections 7.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    ),
                    (
                        "GROUP excludes ! from newsgroup-name",
                        b"GROUP alt!test\r\n",
                        "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "GROUP rejects UTF-8 BOM in newsgroup-name",
                        b"GROUP alt.\xef\xbb\xbftest\r\n",
                        "RFC 3977 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                    ),
                    (
                        "LIST ACTIVE rejects leading wildmat negation",
                        b"LIST ACTIVE !alt.*\r\n",
                        "RFC 3977 sections 4.1 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "LIST ACTIVE.TIMES rejects leading wildmat negation",
                        b"LIST ACTIVE.TIMES !alt.*\r\n",
                        "RFC 3977 sections 4.1 and 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "LIST NEWSGROUPS rejects leading wildmat negation",
                        b"LIST NEWSGROUPS !alt.*\r\n",
                        "RFC 3977 sections 4.1 and 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "NEWNEWS rejects leading wildmat negation",
                        b"NEWNEWS !alt.* 20260101 000000\r\n",
                        "RFC 3977 sections 4.1 and 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "LIST ACTIVE excludes [ from wildmat",
                        b"LIST ACTIVE alt[test\r\n",
                        "RFC 3977 sections 4.1 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "NEWNEWS excludes \\ from wildmat",
                        b"NEWNEWS alt\\test 20260101 000000\r\n",
                        "RFC 3977 sections 4.1 and 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                    ),
                    (
                        "LIST ACTIVE rejects UTF-8 BOM in wildmat",
                        b"LIST ACTIVE comp.\xef\xbb\xbf*\r\n",
                        "RFC 3977 section 3.1 and section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                    ),
                    (
                        "NEWNEWS rejects UTF-8 BOM in wildmat",
                        b"NEWNEWS comp.\xef\xbb\xbf* 20260101 000000\r\n",
                        "RFC 3977 section 3.1 and section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                    ),
                    (
                        "NEWGROUPS extra argument",
                        b"NEWGROUPS 20260101 000000 GMT extra\r\n",
                        "RFC 3977 section 7.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                    ),
                    (
                        "NEWNEWS extra argument",
                        b"NEWNEWS alt.* 20260101 000000 GMT extra\r\n",
                        "RFC 3977 section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                    ),
                    (
                        "LIST ACTIVE.TIMES extra argument",
                        b"LIST ACTIVE.TIMES comp.* extra\r\n",
                        "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                    ),
                    (
                        "LIST NEWSGROUPS extra argument",
                        b"LIST NEWSGROUPS comp.* extra\r\n",
                        "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                    ),
                    (
                        "LIST OVERVIEW.FMT rejects arguments",
                        b"LIST OVERVIEW.FMT MSGID\r\n",
                        "RFC 3977 section 8.4 https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                    ),
                    (
                        "LIST HEADERS rejects unknown selector",
                        b"LIST HEADERS ALL\r\n",
                        "RFC 3977 section 8.6.1 defines only MSGID and RANGE arguments https://www.rfc-editor.org/rfc/rfc3977#section-8.6.1",
                    ),
                    (
                        "LIST DISTRIB.PATS rejects arguments",
                        b"LIST DISTRIB.PATS world\r\n",
                        "RFC 3977 section 7.6.5 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.5",
                    ),
                    (
                        "OVER extra argument",
                        b"OVER 1-2 extra\r\n",
                        "RFC 3977 section 8.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.1",
                    ),
                    (
                        "XOVER message-id selector",
                        b"XOVER <one@example.com>\r\n",
                        "RFC 2980 section 2.8 defines XOVER arguments as a range, not a message-id https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                    ),
                    (
                        "HDR extra argument",
                        b"HDR Subject 1 extra\r\n",
                        "RFC 3977 section 8.5.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                    ),
                    (
                        "XHDR extra argument",
                        b"XHDR Subject 1 extra\r\n",
                        "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                    ),
                    (
                        "AUTHINFO SASL extra argument",
                        b"AUTHINFO SASL PLAIN = extra\r\n",
                        "RFC 4643 section 2.2 defines at most mechanism and initial-response arguments https://www.rfc-editor.org/rfc/rfc4643#section-2.2",
                    ),
                ]);
            }
        }

        mod server_syntax_responses {
            use super::*;

            #[tokio::test]
            async fn rfc3977_compliance_server_syntax_response_matrix() {
                assert_red_server_response_cases(&[
                    ServerResponseCase {
                        name: "QUIT accepts trailing EOL whitespace",
                        reference: "RFC 3977 sections 5.4, 9.2, and 9.8 define EOL as optional SP/TAB before CRLF https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                        input: b"QUIT \t\r\n",
                        expected: b"205 closing connection\r\n",
                    },
                    ServerResponseCase {
                        name: "QUIT closes before pipelined command",
                        reference: "RFC 3977 section 5.4.2 requires QUIT to acknowledge and close the connection https://www.rfc-editor.org/rfc/rfc3977#section-5.4.2",
                        input: b"QUIT\r\nDATE\r\n",
                        expected: b"205 closing connection\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command rejects too-short keyword syntax",
                        reference: "RFC 3977 sections 3.2.1 and 9.2 define unknown-command 500 only for syntactically valid commands https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                        input: b"XY\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command rejects non-alpha keyword syntax",
                        reference: "RFC 3977 sections 3.2.1 and 9.2 require command keywords to start with ALPHA https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                        input: b"1BAD\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command rejects invalid token syntax",
                        reference: "RFC 3977 sections 9.2 and 9.8 define extension command arguments as P-CHAR tokens https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                        input: b"XYZZY bad\0token\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command with valid keyword returns 500",
                        reference: "RFC 3977 section 3.2.1 defines 500 for unknown but syntactically valid commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        input: b"XYZZY valid-token\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command without arguments returns 500",
                        reference: "RFC 3977 sections 3.2.1 and 9.2 define 500 for syntactically valid unknown commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        input: b"XYZZY\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command accepts tab-separated P-CHAR tokens",
                        reference: "RFC 3977 sections 3.2.1, 9.2, and 9.8 define unknown extension command arguments as P-CHAR tokens separated by WS https://www.rfc-editor.org/rfc/rfc3977#section-9.2",
                        input: b"XYZZY one\tTwo-3.\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command accepts punctuation P-CHAR token",
                        reference: "RFC 3977 sections 3.2.1 and 9.8 define P-CHAR as visible characters for command arguments https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"XYZZY !~\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown command accepts UTF-8 P-CHAR token",
                        reference: "RFC 3977 sections 3.1 and 9.8 allow UTF-8 non-ASCII P-CHAR command arguments except BOM https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"XYZZY caf\xc3\xa9\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown extension keyword with hyphen returns 500",
                        reference: "RFC 3977 sections 3.2.1 and 9.8 permit command keywords with hyphen after the initial ALPHA https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"X-FOO token\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "unknown extension keyword with dot returns 500",
                        reference: "RFC 3977 sections 3.2.1 and 9.8 permit command keywords with dot after the initial ALPHA https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"X.FOO token\r\n",
                        expected: b"500 unknown command\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST unknown keyword with trailing token",
                        reference: "RFC 3977 section 7.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6",
                        input: b"LIST FROBNICATE extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "GROUP non-UTF-8 argument",
                        reference: "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"GROUP alt.\xff\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "HDR non-UTF-8 header name",
                        reference: "RFC 3977 sections 8.5.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                        input: b"HDR Subj\xffct 1\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWNEWS non-UTF-8 wildmat",
                        reference: "RFC 3977 sections 7.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                        input: b"NEWNEWS alt.\xff 20260101 000000\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "GROUP excludes ! from newsgroup-name",
                        reference: "RFC 3977 sections 4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"GROUP alt!test\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "GROUP rejects UTF-8 BOM in newsgroup-name",
                        reference: "RFC 3977 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        input: b"GROUP alt.\xef\xbb\xbftest\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST ACTIVE rejects leading wildmat negation",
                        reference: "RFC 3977 sections 4.1 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"LIST ACTIVE !alt.*\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST ACTIVE.TIMES rejects leading wildmat negation",
                        reference: "RFC 3977 sections 4.1 and 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"LIST ACTIVE.TIMES !alt.*\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST NEWSGROUPS rejects leading wildmat negation",
                        reference: "RFC 3977 sections 4.1 and 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"LIST NEWSGROUPS !alt.*\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWNEWS rejects leading wildmat negation",
                        reference: "RFC 3977 sections 4.1 and 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"NEWNEWS !alt.* 20260101 000000\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST ACTIVE excludes [ from wildmat",
                        reference: "RFC 3977 sections 4.1 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"LIST ACTIVE alt[test\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWNEWS excludes \\ from wildmat",
                        reference: "RFC 3977 sections 4.1 and 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-4.1",
                        input: b"NEWNEWS alt\\test 20260101 000000\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST ACTIVE rejects UTF-8 BOM in wildmat",
                        reference: "RFC 3977 section 3.1 and section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        input: b"LIST ACTIVE comp.\xef\xbb\xbf*\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWNEWS rejects UTF-8 BOM in wildmat",
                        reference: "RFC 3977 section 3.1 and section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        input: b"NEWNEWS comp.\xef\xbb\xbf* 20260101 000000\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST ACTIVE.TIMES extra argument",
                        reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                        input: b"LIST ACTIVE.TIMES comp.* extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "LIST NEWSGROUPS extra argument",
                        reference: "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                        input: b"LIST NEWSGROUPS comp.* extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWGROUPS extra argument",
                        reference: "RFC 3977 section 7.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.1",
                        input: b"NEWGROUPS 20260101 000000 GMT extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "NEWNEWS extra argument",
                        reference: "RFC 3977 section 7.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.1",
                        input: b"NEWNEWS alt.* 20260101 000000 GMT extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "OVER extra argument",
                        reference: "RFC 3977 section 8.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.1",
                        input: b"OVER 1-2 extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "HDR extra argument",
                        reference: "RFC 3977 section 8.5.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                        input: b"HDR Subject 1 extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "XOVER extra argument",
                        reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        input: b"XOVER 1-2 extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "XOVER message-id selector",
                        reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        input: b"XOVER <one@example.com>\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "XHDR extra argument",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        input: b"XHDR Subject 1 extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "HDR valid punctuation header-name is syntax-valid but unavailable",
                        reference: "RFC 3977 sections 8.5.1, 8.5.2, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"GROUP alt.test\r\nHDR X_Trace/Path 1\r\n",
                        expected: b"211 3 1 3 alt.test\r\n503 HDR field unavailable\r\n",
                    },
                    ServerResponseCase {
                        name: "XHDR valid punctuation header-name is syntax-valid but unavailable",
                        reference: "RFC 2980 section 2.6 and RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        input: b"GROUP alt.test\r\nXHDR X_Trace/Path 1\r\n",
                        expected: b"211 3 1 3 alt.test\r\n503 HDR field unavailable\r\n",
                    },
                    ServerResponseCase {
                        name: "CHECK extra argument",
                        reference: "RFC 4644 section 2.3 https://www.rfc-editor.org/rfc/rfc4644#section-2.3",
                        input: b"CHECK <check@test> extra\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                    ServerResponseCase {
                        name: "TAKETHIS extra argument",
                        reference: "RFC 4644 section 2.4 https://www.rfc-editor.org/rfc/rfc4644#section-2.4",
                        input: b"TAKETHIS <take@test> extra\r\nHeader: value\r\n\r\nbody\r\n.\r\n",
                        expected: b"501 command syntax error\r\n",
                    },
                ])
                .await;
            }
        }

        mod response_frame_validation {
            use super::*;

            #[test]
            fn rfc3977_compliance_response_frame_valid_shape_matrix() {
                assert_red_response_frame_valid_cases(&[
                    ResponseFrameCase {
                        name: "QUIT accepts bare generic status line",
                        reference: "RFC 3977 section 9.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Quit,
                        frame: b"205\r\n",
                    },
                    ResponseFrameCase {
                        name: "MODE READER accepts posting-permitted response",
                        reference: "RFC 3977 section 5.3.2 defines 200 for posting permitted after MODE READER https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                        kind: RequestKind::ModeReader,
                        frame: b"200 posting permitted\r\n",
                    },
                    ResponseFrameCase {
                        name: "MODE READER accepts posting-prohibited response",
                        reference: "RFC 3977 section 5.3.2 defines 201 for posting prohibited after MODE READER https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                        kind: RequestKind::ModeReader,
                        frame: b"201 posting prohibited\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE accepts timestamp plus trailing comment",
                        reference: "RFC 3977 sections 7.1 and 9.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000 server clock\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE missing message-id error accepts bare generic status line",
                        reference: "RFC 3977 sections 3.2.1 and 9.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Article,
                        frame: b"430\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic temporary unavailable error",
                        reference: "RFC 3977 section 3.2.1 defines 400 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"400 service temporarily unavailable\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic capability-required error",
                        reference: "RFC 3977 sections 3.2.1 and 9.4.2 define 401 with a capability-label argument https://www.rfc-editor.org/rfc/rfc3977#section-9.4.2",
                        kind: RequestKind::Article,
                        frame: b"401 READER capability required\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic privacy-required error",
                        reference: "RFC 3977 section 3.2.1 defines 403 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"403 privacy required\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic authentication-required error",
                        reference: "RFC 3977 section 3.2.1 defines 480 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"480 authentication required\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic TLS-required error",
                        reference: "RFC 3977 section 3.2.1 defines 483 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"483 command unavailable until TLS has been negotiated\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown extension accepts generic unknown-command error",
                        reference: "RFC 3977 section 3.2.1 defines 500 for unknown commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Unknown,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic syntax error",
                        reference: "RFC 3977 section 3.2.1 defines 501 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"501 command syntax error\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic service unavailable error",
                        reference: "RFC 3977 section 3.2.1 defines 502 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"502 service unavailable\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic feature unavailable error",
                        reference: "RFC 3977 section 3.2.1 defines 503 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"503 feature unavailable\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts generic encoding error",
                        reference: "RFC 3977 section 3.2.1 defines 504 as a generic response code https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Article,
                        frame: b"504 base64 encoding error\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER accepts legacy no-current-group error",
                        reference: "RFC 2980 section 2.8.1 https://www.rfc-editor.org/rfc/rfc2980#section-2.8.1",
                        kind: RequestKind::Xover,
                        frame: b"412 no newsgroup selected\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST unavailable error accepts bare generic status line",
                        reference: "RFC 3977 sections 3.2.1, 6.3.1, and 9.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Post,
                        frame: b"440\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST accepts send-article continuation",
                        reference: "RFC 3977 section 6.3.1 defines 340 when the server is ready to receive a posted article https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                        kind: RequestKind::Post,
                        frame: b"340 send article to be posted\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST accepts article-posted completion",
                        reference: "RFC 3977 section 6.3.1 defines 240 when the article has been received OK https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                        kind: RequestKind::Post,
                        frame: b"240 article received OK\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST accepts posting failed response",
                        reference: "RFC 3977 section 6.3.1 defines 441 when posting failed https://www.rfc-editor.org/rfc/rfc3977#section-6.3.1",
                        kind: RequestKind::Post,
                        frame: b"441 posting failed\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE accepts send-article continuation",
                        reference: "RFC 3977 section 6.3.2 defines 335 when the server is ready to receive a transferred article https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                        kind: RequestKind::Ihave,
                        frame: b"335 send article to be transferred\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE accepts article-transferred completion",
                        reference: "RFC 3977 section 6.3.2 defines 235 when the article has been transferred OK https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                        kind: RequestKind::Ihave,
                        frame: b"235 article transferred OK\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE accepts article-not-wanted response",
                        reference: "RFC 3977 section 6.3.2 defines 435 when the article is not wanted https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                        kind: RequestKind::Ihave,
                        frame: b"435 article not wanted\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE accepts transfer-failed-try-again response",
                        reference: "RFC 3977 section 6.3.2 defines 436 when transfer failed but may be retried https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                        kind: RequestKind::Ihave,
                        frame: b"436 transfer failed; try again later\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE accepts transfer-failed-do-not-retry response",
                        reference: "RFC 3977 section 6.3.2 defines 437 when transfer failed and must not be retried https://www.rfc-editor.org/rfc/rfc3977#section-6.3.2",
                        kind: RequestKind::Ihave,
                        frame: b"437 transfer failed; do not retry\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK accepts retry response with message-id",
                        reference: "RFC 4644 section 2.4.1 defines 431 with the checked message-id https://www.rfc-editor.org/rfc/rfc4644#section-2.4.1",
                        kind: RequestKind::Check,
                        frame: b"431 <check@test> transfer not possible; try again later\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK accepts not-wanted response with message-id",
                        reference: "RFC 4644 section 2.4.1 defines 438 with the checked message-id https://www.rfc-editor.org/rfc/rfc4644#section-2.4.1",
                        kind: RequestKind::Check,
                        frame: b"438 <check@test> article not wanted\r\n",
                    },
                    ResponseFrameCase {
                        name: "TAKETHIS accepts rejected response with message-id",
                        reference: "RFC 4644 section 2.5.1 defines 439 with the transferred message-id https://www.rfc-editor.org/rfc/rfc4644#section-2.5.1",
                        kind: RequestKind::TakeThis,
                        frame: b"439 <take@test> transfer rejected; do not retry\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts syntax error response",
                        reference: "RFC 3977 section 5.2.2 permits 501 for non-keyword CAPABILITIES arguments https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"501 syntax error in keyword\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT accepts syntax error response",
                        reference: "RFC 3977 section 5.4.2 permits 501 only when QUIT arguments are provided https://www.rfc-editor.org/rfc/rfc3977#section-5.4.2",
                        kind: RequestKind::Quit,
                        frame: b"501 syntax error in arguments\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS accepts unable-to-initiate-TLS response",
                        reference: "RFC 4642 section 2.2 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"580 can not initiate TLS negotiation\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS accepts begin-TLS-negotiation response",
                        reference: "RFC 4642 section 2.2 defines 382 when the server is ready to begin TLS negotiation https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"382 continue with TLS negotiation\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT accepts UTF-8 trailing comment text",
                        reference: "RFC 3977 sections 9.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Quit,
                        frame: b"205 closing caf\xc3\xa9\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE accepts UTF-8 trailing comment text",
                        reference: "RFC 3977 sections 7.1, 9.4.1, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000 clock caf\xc3\xa9\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE accepts defined and private status tokens",
                        reference: "RFC 3977 sections 7.6.3 and 9.4 plus RFC 6048 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.y 3 1 y\r\nalt.n 3 1 n\r\nalt.m 3 1 m\r\nalt.x 3 1 x\r\nalt.j 3 1 j\r\nalt.redirect 3 1 =alt.target\r\nalt.private 3 1 archived\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP accepts wildmat-exact punctuation in group name",
                        reference: "RFC 3977 sections 6.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Group,
                        frame: b"211 3 1 3 alt:test/with@punct\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE accepts wildmat-exact punctuation in group name",
                        reference: "RFC 3977 sections 7.6.3 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListActive,
                        frame:
                            b"215 list of newsgroups follows\r\nalt:test/with@punct 3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE accepts one-or-more SP field separators",
                        reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test  3   1    y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE accepts leading-zero water marks",
                        reference: "RFC 3977 sections 7.6.3 and 9.8 permit leading zeroes in article-number fields https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 0000000003 0000000001 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP accepts RFC empty group water-mark encodings",
                        reference: "RFC 3977 section 6.1.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::Group,
                        frame: b"211 0 4000 3999 alt.empty\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP accepts RFC all-zero empty group summary",
                        reference: "RFC 3977 sections 6.1.1.2 and 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 0 0 0 alt.empty\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP accepts sorted article-number body lines",
                        reference: "RFC 3977 section 6.1.2.2 returns article numbers in numerical order https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n1\r\n2\r\n3\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP accepts RFC maximum article number with leading zeroes",
                        reference: "RFC 3977 sections 3.2.1, 6.1, and 6.1.2 permit leading zeroes and cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::ListGroup,
                        frame: b"211 1 0000002147483647 0000002147483647 alt.test\r\n0000002147483647\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE accepts preferred empty group water marks",
                        reference: "RFC 3977 sections 6.1.1.2 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.empty 3999 4000 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS accepts defined and private status tokens",
                        reference: "RFC 3977 sections 7.3, 7.6.3, and 9.4 plus RFC 6048 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-9.4",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.y 3 1 y\r\nalt.x 3 1 x\r\nalt.redirect 3 1 =alt.target\r\nalt.private 3 1 archived\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS accepts one-or-more SP active row separators",
                        reference: "RFC 3977 sections 7.3 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.3",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test  3   1    y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS accepts leading-zero active row water marks",
                        reference: "RFC 3977 sections 7.3, 7.6.3, and 9.8 permit leading zeroes in article-number fields https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 0000000003 0000000001 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS accepts message-id body lines",
                        reference: "RFC 3977 section 7.4.2 says NEWNEWS returns message-id lines https://www.rfc-editor.org/rfc/rfc3977#section-7.4.2",
                        kind: RequestKind::NewNews,
                        frame: b"230 list of new articles follows\r\n<one@test>\r\n<two@test>\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS accepts empty message-id list",
                        reference: "RFC 3977 sections 7.4.2 and 3.1.1 permit an empty multiline response terminated by dot https://www.rfc-editor.org/rfc/rfc3977#section-7.4.2",
                        kind: RequestKind::NewNews,
                        frame: b"230 list of new articles follows\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES accepts one-or-more SP field separators",
                        reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test  1715907600   admin test creator\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES accepts UTF-8 U-TEXT creator",
                        reference: "RFC 3977 sections 7.6.4 and 9.6 define newsgroup-creator as U-TEXT https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 caf\xc3\xa9-admin\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES accepts U-CHAR controls after leading P-CHAR",
                        reference: "RFC 3977 sections 7.6.4 and 9.6 define U-TEXT as P-CHAR followed by U-CHARs https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 admin\x01creator\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS accepts byte-oriented S-TEXT description",
                        reference: "RFC 3977 sections 7.6.6 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test caf\xe9 group\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS accepts S-TEXT description starting with CTRL",
                        reference: "RFC 3977 sections 7.6.6 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test \x01control-prefixed\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS accepts TAB as response WS separator",
                        reference: "RFC 3977 sections 7.6.6, 9.2, and 9.6 define NEWSGROUPS rows with WS before S-TEXT https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test\tGeneral Usenet testing\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS accepts colon inside distribution token",
                        reference: "RFC 3977 sections 7.6.5 and 9.6 define distribution as token https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:*:local:world\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT accepts legacy Bytes and Lines fields",
                        reference: "RFC 3977 section 8.4 and RFC 2980 section 2.1.7 define overview field order compatibility https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\nBytes:\r\nLines:\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT accepts full optional header marker",
                        reference: "RFC 3977 section 8.4 says LIST OVERVIEW.FMT optional fields may use the :full suffix https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\nXref:full\r\n:x-article-number\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT accepts uppercase full optional header marker",
                        reference: "RFC 3977 section 8.4 says the full suffix may use uppercase, lowercase, or mixed case https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\nBytes:\r\nLines:\r\nDistribution:FULL\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS accepts all-headers marker with metadata names",
                        reference: "RFC 3977 section 8.6.2 permits LIST HEADERS to advertise all headers with ':' and metadata names https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n:\r\n:bytes\r\n:lines\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS accepts empty field list",
                        reference: "RFC 3977 section 8.6.2 says the LIST HEADERS list may be empty https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS accepts metadata-only field list",
                        reference: "RFC 3977 section 8.6.2 says metadata item names include the leading colon https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n:bytes\r\n:lines\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS accepts priority wildmat distribution triples",
                        reference: "RFC 3977 sections 7.6.5 and 9.6 define LIST DISTRIB.PATS rows as priority:wildmat:distribution https://www.rfc-editor.org/rfc/rfc3977#section-7.6.5",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:*:world\r\n10:comp.lang.?:local\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS accepts punctuation distribution token",
                        reference: "RFC 3977 sections 7.6.5 and 9.8 define distribution as a P-CHAR token https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:*.local:local.test!edge\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts TAB-separated WS tokens",
                        reference: "RFC 3977 sections 5.2 and 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION\t2\r\nIMPLEMENTATION\tbench\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts case-insensitive VERSION label",
                        reference: "RFC 3977 sections 3.3.1 and 5.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-3.3.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVersion 2\r\nreader\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts P-CHAR capability arguments",
                        reference: "RFC 3977 sections 5.2, 9.5, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\nIMPLEMENTATION caf\xc3\xa9 build!\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts RFC extension capability shapes",
                        reference: "RFC 4642 section 3.2, RFC 4643 section 3.4, and RFC 4644 section 3.4 https://www.rfc-editor.org/rfc/rfc4643#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\nSTARTTLS\r\nSTREAMING\r\nAUTHINFO USER SASL\r\nSASL CRAM-MD5 DIGEST-MD5 GSSAPI PLAIN EXTERNAL\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts multiple VERSION tokens",
                        reference: "RFC 3977 section 5.2.2 allows VERSION to list one or more supported protocol versions https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2 3\r\nREADER\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts mode switching and posting capability labels",
                        reference: "RFC 3977 sections 3.4.2, 5.2, 6.3.1, and 6.3.2 define MODE-READER, POST, and IHAVE capabilities https://www.rfc-editor.org/rfc/rfc3977#section-3.4.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\nMODE-READER\r\nPOST\r\nIHAVE\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts reader LIST OVER HDR and NEWNEWS arguments",
                        reference: "RFC 3977 sections 5.2, 7.6, 8.3, and 8.5 define argument-bearing reader capability labels https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\nLIST ACTIVE ACTIVE.TIMES DISTRIB.PATS NEWSGROUPS OVERVIEW.FMT HEADERS\r\nOVER MSGID\r\nHDR\r\nNEWNEWS\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts reserved future line",
                        reference: "RFC 3977 section 3.3.1 says clients must ignore capability lines beginning with non-letters https://www.rfc-editor.org/rfc/rfc3977#section-3.3.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\n1RESERVED future-token\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES accepts bare AUTHINFO capability",
                        reference: "RFC 4643 section 3.4 defines AUTHINFO as followed by zero or more USER/SASL variants https://www.rfc-editor.org/rfc/rfc4643#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 capability list follows\r\nVERSION 2\r\nAUTHINFO\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP accepts UTF-8 multiline text",
                        reference: "RFC 3977 section 7.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.2",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\nCommands include CAPABILITIES\r\nUTF-8 caf\xc3\xa9\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP accepts dot-stuffed text line",
                        reference: "RFC 3977 sections 3.1.1 and 7.2 require dot-stuffing for dot-prefixed multiline data lines https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\n..dot-prefixed help text\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR accepts empty hdr-content after required space",
                        reference: "RFC 3977 sections 8.5.1 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1 \r\n2 value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR accepts omitted space for empty hdr-content",
                        reference: "RFC 3977 section 8.5.2 allows the space after the article number to be omitted when header content is empty https://www.rfc-editor.org/rfc/rfc3977#section-8.5.2",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1\r\n2 value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR accepts byte-oriented S-NONTAB hdr-content",
                        reference: "RFC 3977 sections 8.5.1, 9.4.3, and 10.2 https://www.rfc-editor.org/rfc/rfc3977#section-10.2",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1 caf\xe9\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR accepts message-id response row key",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"221 headers follow\r\n<one@test> value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR accepts legacy no matching headers marker",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"221 headers follow\r\n(none)\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER accepts omitted trailing optional overview fields",
                        reference: "RFC 3977 section 8.3.2 allows optional fields after the first eight overview fields to be omitted https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER accepts empty bytes and lines metadata fields",
                        reference: "RFC 3977 sections 8.3.2 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t\t\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER accepts byte-oriented mandatory overview hdr-content",
                        reference: "RFC 3977 sections 8.3.2, 9.4.3, and 10.2 https://www.rfc-editor.org/rfc/rfc3977#section-10.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tcaf\xe9\tfrom@test\tdate\t<one@test>\t\t1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER accepts byte-oriented labeled optional overview field",
                        reference: "RFC 3977 sections 8.3.2, 9.4.3, and 10.2 https://www.rfc-editor.org/rfc/rfc3977#section-10.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\tXref: caf\xe9\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER accepts empty bytes metadata with numeric lines",
                        reference: "RFC 2980 section 2.8 and RFC 3977 section 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER accepts legacy unlabeled optional overview field",
                        reference: "RFC 2980 sections 2.1.7 and 2.8 permit optional XOVER fields from LIST OVERVIEW.FMT without full header labels https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\tnews.example.test!not-for-mail\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL 283 accepts trailing comment after challenge",
                        reference: "RFC 3977 section 9.4.1 and RFC 4643 section 3.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::AuthInfo,
                        frame: b"283 c2VydmVyLWZpbmFsLWRhdGE= success data follows\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL 383 accepts trailing comment after zero-length challenge",
                        reference: "RFC 3977 section 9.4.1 and RFC 4643 section 3.3 https://www.rfc-editor.org/rfc/rfc4643#section-3.3",
                        kind: RequestKind::AuthInfo,
                        frame: b"383 = continue exchange\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO USER accepts password-required continuation",
                        reference: "RFC 4643 sections 2.3 and 4 define 381 for AUTHINFO USER password continuation https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfoUser,
                        frame: b"381 password required\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO USER accepts authentication-accepted response",
                        reference: "RFC 4643 section 4 defines 281 for AUTHINFO USER authentication accepted https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfoUser,
                        frame: b"281 authentication accepted\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO PASS accepts authentication-accepted response",
                        reference: "RFC 4643 section 4 defines 281 for AUTHINFO PASS authentication accepted https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfoPass,
                        frame: b"281 authentication accepted\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL accepts authentication-accepted response",
                        reference: "RFC 4643 sections 2.4.1 and 4 define 281 for AUTHINFO SASL authentication accepted https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfo,
                        frame: b"281 authentication accepted\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO USER accepts authentication-failed response",
                        reference: "RFC 4643 section 4 defines 481 for AUTHINFO USER authentication failed or rejected https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfoUser,
                        frame: b"481 authentication failed\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO PASS accepts out-of-sequence response",
                        reference: "RFC 4643 section 4 defines 482 for AUTHINFO PASS authentication commands issued out of sequence https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfoPass,
                        frame: b"482 authentication commands issued out of sequence\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL accepts protocol-error response",
                        reference: "RFC 4643 sections 2.4.1 and 4 define 482 for AUTHINFO SASL protocol error https://www.rfc-editor.org/rfc/rfc4643#section-4",
                        kind: RequestKind::AuthInfo,
                        frame: b"482 SASL protocol error\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE accepts RFC article multiline content",
                        reference: "RFC 3977 sections 3.6 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Article,
                        frame: b"220 1 <article@test> article follows\r\nSubject: ok\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HEAD accepts RFC header multiline content",
                        reference: "RFC 3977 sections 3.6 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Head,
                        frame: b"221 1 <head@test> headers follow\r\nSubject: ok\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "BODY accepts RFC body multiline content",
                        reference: "RFC 3977 sections 3.6 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Body,
                        frame: b"222 1 <body@test> body follows\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown multiline response accepts generic content lines",
                        reference: "RFC 3977 sections 3.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Unknown,
                        frame: b"100 extension multiline follows\r\n\r\nplain\r\n..dot-stuffed\r\nbinary-\xff\r\n.\r\n",
                    },
                ]);
            }

            #[test]
            fn rfc4643_compliance_authinfo_sasl_long_response_line_matrix() {
                // RFC 4643 sections 2.4.1 and 7.2 allow AUTHINFO SASL 283 and
                // 383 response lines to exceed the RFC 3977 512-octet response
                // initial-line limit when carrying SASL challenge data:
                // https://www.rfc-editor.org/rfc/rfc4643#section-2.4.1
                // https://www.rfc-editor.org/rfc/rfc4643#section-7.2
                let challenge = "A".repeat(protocol::MAX_INITIAL_RESPONSE_LINE_BYTES);
                for (name, status) in [
                    ("AUTHINFO SASL 283 long success data", "283"),
                    ("AUTHINFO SASL 383 long challenge", "383"),
                ] {
                    let frame = format!("{status} {challenge}\r\n");
                    assert!(
                        frame.len() > protocol::MAX_INITIAL_RESPONSE_LINE_BYTES,
                        "{name}: generated frame should exceed the base NNTP line limit"
                    );
                    assert!(
                        frame.len() <= protocol::MAX_AUTHINFO_SASL_RESPONSE_LINE_BYTES,
                        "{name}: generated frame should remain inside the implementation SASL line limit"
                    );

                    assert!(
                        matches!(
                            protocol::ResponseFrame::parse(RequestKind::AuthInfo, frame.as_bytes()),
                            protocol::ResponseFrameParse::Complete(_)
                        ),
                        "{name}: long AUTHINFO SASL frame should parse"
                    );
                    assert!(
                        matches!(
                            protocol::ResponseInitial::parse(
                                RequestKind::AuthInfo,
                                frame.as_bytes()
                            ),
                            protocol::ResponseInitialParse::Complete(_)
                        ),
                        "{name}: long AUTHINFO SASL initial response should parse"
                    );
                }
            }

            #[test]
            fn rfc3977_compliance_single_line_response_consumes_only_initial_line() {
                // RFC 3977 sections 3.1 and 9.4 define single-line responses
                // as complete at the response initial-line CRLF. Extra bytes
                // may be the next pipelined response and must remain unconsumed:
                // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
                assert_red_response_frame_consumed_cases(&[
                    ResponseFrameConsumedCase {
                        name: "STAT single-line response before stray dot line",
                        reference: "RFC 3977 sections 3.1 and 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Stat,
                        frame: b"223 1 <stat@test> article exists\r\n.\r\n",
                        expected_consumed: b"223 1 <stat@test> article exists\r\n".len(),
                        expected_status: 223,
                    },
                    ResponseFrameConsumedCase {
                        name: "DATE single-line response before pipelined ARTICLE",
                        reference: "RFC 3977 sections 3.1 and 7.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000\r\n220 1 <a@test> article follows\r\nSubject: one\r\n\r\nbody\r\n.\r\n",
                        expected_consumed: b"111 20260602120000\r\n".len(),
                        expected_status: 111,
                    },
                    ResponseFrameConsumedCase {
                        name: "AUTHINFO USER continuation before pipelined CAPABILITIES",
                        reference: "RFC 3977 section 3.1 and RFC 4643 section 2.3 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::AuthInfoUser,
                        frame: b"381 more authentication information required\r\n101 capability list follows\r\nVERSION 2\r\n.\r\n",
                        expected_consumed: b"381 more authentication information required\r\n".len(),
                        expected_status: 381,
                    },
                    ResponseFrameConsumedCase {
                        name: "GROUP single-line response before non-response trailer",
                        reference: "RFC 3977 sections 3.1 and 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Group,
                        frame: b"211 3 1 3 alt.test\r\n1\r\n2\r\n.\r\n",
                        expected_consumed: b"211 3 1 3 alt.test\r\n".len(),
                        expected_status: 211,
                    },
                ]);
            }

            #[test]
            fn rfc3977_compliance_response_frame_validation_matrix() {
                assert_red_response_frame_invalid_cases(&[
                    ResponseFrameCase {
                        name: "response status rejects 000 class",
                        reference: "RFC 3977 sections 3.2 and 9.4 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Unknown,
                        frame: b"000 invalid response class\r\n",
                    },
                    ResponseFrameCase {
                        name: "response status rejects 099 class",
                        reference: "RFC 3977 sections 3.2 and 9.4 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Unknown,
                        frame: b"099 invalid response class\r\n",
                    },
                    ResponseFrameCase {
                        name: "response status rejects 600 class",
                        reference: "RFC 3977 sections 3.2 and 9.4 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Unknown,
                        frame: b"600 invalid response class\r\n",
                    },
                    ResponseFrameCase {
                        name: "response status rejects 999 class",
                        reference: "RFC 3977 sections 3.2 and 9.4 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Unknown,
                        frame: b"999 invalid response class\r\n",
                    },
                    ResponseFrameCase {
                        name: "response line requires separator after status",
                        reference: "RFC 3977 sections 3.1 and 9.4 https://www.rfc-editor.org/rfc/rfc3977#section-9.4",
                        kind: RequestKind::Body,
                        frame: b"222body follows\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown multiline response rejects NUL content octet",
                        reference: "RFC 3977 sections 3.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Unknown,
                        frame: b"100 extension multiline follows\r\nvalid\r\nbad\0content\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown multiline response rejects bare LF content",
                        reference: "RFC 3977 sections 3.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Unknown,
                        frame: b"100 extension multiline follows\r\nvalid\nbad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown multiline response rejects bare CR content",
                        reference: "RFC 3977 sections 3.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Unknown,
                        frame: b"100 extension multiline follows\r\nvalid\rbad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "unknown multiline response rejects unstuffed dot line",
                        reference: "RFC 3977 sections 3.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Unknown,
                        frame: b"100 extension multiline follows\r\n.dot-prefixed\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS rejects authentication required 480",
                        reference: "RFC 4642 section 2.2 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"480 authentication required\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS rejects TLS-required 483",
                        reference: "RFC 4642 section 2.2 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"483 command unavailable until TLS has been negotiated\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS rejects QUIT success response",
                        reference: "RFC 4642 section 2.2 limits STARTTLS success to 382 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"205 closing connection\r\n",
                    },
                    ResponseFrameCase {
                        name: "STARTTLS rejects AUTHINFO success response",
                        reference: "RFC 4642 section 2.2 and RFC 4643 section 4 bind STARTTLS success to 382 and AUTHINFO success to 281 https://www.rfc-editor.org/rfc/rfc4642#section-2.2",
                        kind: RequestKind::StartTls,
                        frame: b"281 authentication accepted\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects unknown command response",
                        reference: "RFC 3977 section 5.2.2 says CAPABILITIES MUST NOT generate response codes other than 101 or 501 https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects unavailable feature response",
                        reference: "RFC 3977 section 5.2.2 says CAPABILITIES MUST NOT generate response codes other than 101 or 501 https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"503 feature not supported\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT rejects unknown command response",
                        reference: "RFC 3977 section 5.4.2 says QUIT MUST NOT generate response codes other than 205 or argument-syntax 501 https://www.rfc-editor.org/rfc/rfc3977#section-5.4.2",
                        kind: RequestKind::Quit,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT rejects permanent unavailable response",
                        reference: "RFC 3977 section 5.4.2 says QUIT MUST NOT generate response codes other than 205 or argument-syntax 501 https://www.rfc-editor.org/rfc/rfc3977#section-5.4.2",
                        kind: RequestKind::Quit,
                        frame: b"502 service unavailable\r\n",
                    },
                    ResponseFrameCase {
                        name: "MODE READER rejects CAPABILITIES success response",
                        reference: "RFC 3977 section 5.3.2 limits MODE READER success responses to 200 or 201 https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                        kind: RequestKind::ModeReader,
                        frame: b"101 capability list follows\r\nVERSION 2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "MODE READER rejects QUIT success response",
                        reference: "RFC 3977 section 5.3.2 limits MODE READER success responses to 200 or 201 https://www.rfc-editor.org/rfc/rfc3977#section-5.3.2",
                        kind: RequestKind::ModeReader,
                        frame: b"205 closing connection\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects DATE success response",
                        reference: "RFC 3977 sections 7.1.2 and 7.2.2 bind DATE to 111 and HELP to 100 https://www.rfc-editor.org/rfc/rfc3977#section-7.2.2",
                        kind: RequestKind::Help,
                        frame: b"111 20260602120000\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects HELP success response",
                        reference: "RFC 3977 sections 7.1.2 and 7.2.2 bind DATE to 111 and HELP to 100 https://www.rfc-editor.org/rfc/rfc3977#section-7.1.2",
                        kind: RequestKind::Date,
                        frame: b"100 help follows\r\nDATE\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS rejects LIST success response",
                        reference: "RFC 3977 sections 7.3.2 and 7.6.2 bind NEWGROUPS to 231 and LIST to 215 https://www.rfc-editor.org/rfc/rfc3977#section-7.3.2",
                        kind: RequestKind::NewGroups,
                        frame: b"215 list of newsgroups follows\r\nalt.test 3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS rejects NEWGROUPS success response",
                        reference: "RFC 3977 sections 7.3.2 and 7.4.2 bind NEWGROUPS to 231 and NEWNEWS to 230 https://www.rfc-editor.org/rfc/rfc3977#section-7.4.2",
                        kind: RequestKind::NewNews,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects NEWGROUPS success response",
                        reference: "RFC 3977 sections 7.3.2 and 7.6.3 bind NEWGROUPS to 231 and LIST ACTIVE to 215 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects OVER success response",
                        reference: "RFC 3977 sections 8.3.2 and 8.4 bind OVER to 224 and LIST OVERVIEW.FMT to 215 https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"224 overview information follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects HDR success response",
                        reference: "RFC 3977 sections 8.5.2 and 8.6.2 bind HDR to 225 and LIST HEADERS to 215 https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"225 headers follow\r\n1 Subject\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HEAD rejects unknown mandatory command response",
                        reference: "RFC 3977 section 3.2.1 and Appendix B say servers MUST NOT generate 500 for mandatory commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Head,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects unknown mandatory command response",
                        reference: "RFC 3977 section 3.2.1 and Appendix B say servers MUST NOT generate 500 for mandatory commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Help,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "STAT rejects unknown mandatory command response",
                        reference: "RFC 3977 section 3.2.1 and Appendix B say servers MUST NOT generate 500 for mandatory commands https://www.rfc-editor.org/rfc/rfc3977#section-3.2.1",
                        kind: RequestKind::Stat,
                        frame: b"500 unknown command\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO USER rejects authentication required 480",
                        reference: "RFC 4643 section 2.3 https://www.rfc-editor.org/rfc/rfc4643#section-2.3",
                        kind: RequestKind::AuthInfoUser,
                        frame: b"480 authentication required\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO PASS rejects authentication required 480",
                        reference: "RFC 4643 section 2.3 https://www.rfc-editor.org/rfc/rfc4643#section-2.3",
                        kind: RequestKind::AuthInfoPass,
                        frame: b"480 authentication required\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL rejects authentication required 480",
                        reference: "RFC 4643 section 2.3 https://www.rfc-editor.org/rfc/rfc4643#section-2.3",
                        kind: RequestKind::AuthInfo,
                        frame: b"480 authentication required\r\n",
                    },
                    ResponseFrameCase {
                        name: "STAT rejects ARTICLE success code",
                        reference: "RFC 3977 sections 6.2.1 and 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2",
                        kind: RequestKind::Stat,
                        frame:
                            b"220 1 <a@test> article follows\r\nSubject: one\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "STAT rejects missing article number",
                        reference: "RFC 3977 section 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.4",
                        kind: RequestKind::Stat,
                        frame: b"223 <stat@test> article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "LAST rejects malformed message-id argument",
                        reference: "RFC 3977 section 6.1.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                        kind: RequestKind::Last,
                        frame: b"223 1 stat@test article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects no-current-group response",
                        reference: "RFC 3977 section 6.1.1 lists 411, not 412, for unsuccessful GROUP selection https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        kind: RequestKind::Group,
                        frame: b"412 no newsgroup selected\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEXT rejects non-numeric article number",
                        reference: "RFC 3977 section 6.1.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                        kind: RequestKind::Next,
                        frame: b"223 next <stat@test> article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEXT rejects overlong article number",
                        reference: "RFC 3977 section 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Next,
                        frame: b"223 12345678901234567 <stat@test> article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEXT rejects article number over RFC maximum",
                        reference: "RFC 3977 section 6.1 caps article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::Next,
                        frame: b"223 2147483648 <stat@test> article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects STAT success code",
                        reference: "RFC 3977 sections 6.2.1 and 6.2.4 https://www.rfc-editor.org/rfc/rfc3977#section-6.2",
                        kind: RequestKind::Article,
                        frame: b"223 1 <a@test> article exists\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects missing article number",
                        reference: "RFC 3977 section 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.1",
                        kind: RequestKind::Article,
                        frame: b"220 <a@test> article follows\r\nSubject: bad\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects overlong article number",
                        reference: "RFC 3977 sections 6.2.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Article,
                        frame: b"220 12345678901234567 <a@test> article follows\r\nSubject: bad\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects missing header block",
                        reference: "RFC 3977 sections 3.6 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Article,
                        frame: b"220 1 <a@test> article follows\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects header without required space",
                        reference: "RFC 3977 sections 3.6 and 9.7 https://www.rfc-editor.org/rfc/rfc3977#section-9.7",
                        kind: RequestKind::Article,
                        frame: b"220 1 <a@test> article follows\r\nSubject:bad\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HEAD rejects non-numeric article number",
                        reference: "RFC 3977 section 6.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.2",
                        kind: RequestKind::Head,
                        frame: b"221 one <a@test> article retrieved\r\nSubject: bad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HEAD rejects article body separator",
                        reference: "RFC 3977 sections 6.2.2 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Head,
                        frame: b"221 1 <head@test> headers follow\r\nSubject: bad\r\n\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HEAD rejects missing header block",
                        reference: "RFC 3977 sections 3.6 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Head,
                        frame: b"221 1 <head@test> headers follow\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "BODY rejects malformed message-id argument",
                        reference: "RFC 3977 section 6.2.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.2.3",
                        kind: RequestKind::Body,
                        frame: b"222 1 a@test body follows\r\nbody\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "BODY rejects NUL body octet",
                        reference: "RFC 3977 sections 3.6 and 9.7 https://www.rfc-editor.org/rfc/rfc3977#section-9.7",
                        kind: RequestKind::Body,
                        frame: b"222 1 <body@test> body follows\r\nbad\0body\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LAST rejects zero article number",
                        reference: "RFC 3977 sections 6.1.3 and 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.3",
                        kind: RequestKind::Last,
                        frame: b"223 0 <last@test> article retrieved\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEXT rejects zero article number",
                        reference: "RFC 3977 sections 6.1.4 and 6.2.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.4",
                        kind: RequestKind::Next,
                        frame: b"223 0 <next@test> article retrieved\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects LIST success code",
                        reference: "RFC 3977 sections 7.2 and 7.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.2",
                        kind: RequestKind::Help,
                        frame: b"215 list follows\r\nalt.test 1 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects non-UTF-8 help text",
                        reference: "RFC 3977 section 7.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.2",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\ninvalid caf\xe9\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects unstuffed dot-prefixed text line",
                        reference: "RFC 3977 sections 3.1.1 and 7.2 require dot-prefixed multiline data lines to be dot-stuffed https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\n.dot-prefixed help text\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects unstuffed dot-prefixed reserved line",
                        reference: "RFC 3977 sections 3.1.1, 3.3.1, and 5.2 require dot-prefixed multiline data lines to be dot-stuffed https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\n.dot-prefixed-reserved\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST rejects CAPABILITIES success code",
                        reference: "RFC 3977 sections 5.2 and 7.6 https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                        kind: RequestKind::List,
                        frame: b"101 Capability list:\r\nVERSION 2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects malformed timestamp",
                        reference: "RFC 3977 sections 7.1 and 7.5 https://www.rfc-editor.org/rfc/rfc3977#section-7.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260132000000\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects non-timestamp response text",
                        reference: "RFC 3977 sections 7.1 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-7.1",
                        kind: RequestKind::Date,
                        frame: b"111 server date follows\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects empty timestamp response argument",
                        reference: "RFC 3977 sections 7.1 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.2",
                        kind: RequestKind::Date,
                        frame: b"111  20260602120000\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects non-UTF-8 trailing comment",
                        reference: "RFC 3977 sections 9.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000 invalid caf\xe9\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects UTF-8 BOM in trailing comment",
                        reference: "RFC 3977 section 3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000 clock \xef\xbb\xbfmark\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT rejects NUL in trailing comment",
                        reference: "RFC 3977 sections 9.4.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Quit,
                        frame: b"205 closing\0now\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT rejects UTF-8 BOM in trailing comment",
                        reference: "RFC 3977 sections 3.1 and 9.4.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Quit,
                        frame: b"205 closing \xef\xbb\xbfnow\r\n",
                    },
                    ResponseFrameCase {
                        name: "generic error rejects non-UTF-8 trailing comment",
                        reference: "RFC 3977 sections 3.2.1, 9.4.1, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1",
                        kind: RequestKind::Article,
                        frame: b"430 missing caf\xe9\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects article-specific 430 error",
                        reference: "RFC 3977 sections 3.2 and 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Group,
                        frame: b"430 no article with that message-id\r\n",
                    },
                    ResponseFrameCase {
                        name: "ARTICLE rejects posting-specific 440 error",
                        reference: "RFC 3977 sections 3.2 and 6.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Article,
                        frame: b"440 posting not permitted\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects group-specific 411 error",
                        reference: "RFC 3977 sections 3.2, 5.2, and 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Capabilities,
                        frame: b"411 no such newsgroup\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST rejects transfer-specific 435 error",
                        reference: "RFC 3977 sections 3.2 and 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::Post,
                        frame: b"435 article not wanted\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK rejects TAKETHIS-specific 439 error",
                        reference: "RFC 4644 sections 2.4 and 2.5 https://www.rfc-editor.org/rfc/rfc4644#section-2.4",
                        kind: RequestKind::Check,
                        frame: b"439 <take@test> transfer rejected\r\n",
                    },
                    ResponseFrameCase {
                        name: "generic 401 rejects missing capability label",
                        reference: "RFC 3977 sections 3.2.1 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.2",
                        kind: RequestKind::Article,
                        frame: b"401\r\n",
                    },
                    ResponseFrameCase {
                        name: "generic 401 rejects invalid capability label",
                        reference: "RFC 3977 sections 3.2.1 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.2",
                        kind: RequestKind::Capabilities,
                        frame: b"401 READER_required\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects missing count/low/high/group arguments",
                        reference: "RFC 3977 section 6.1.1 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        kind: RequestKind::Group,
                        frame: b"211 group selected\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects invalid group name argument",
                        reference: "RFC 3977 sections 6.1.1 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1",
                        kind: RequestKind::Group,
                        frame: b"211 3 1 3 alt!test\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects overlong high-water article number",
                        reference: "RFC 3977 sections 6.1.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Group,
                        frame: b"211 3 1 12345678901234567 alt.test\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects high-water article number over RFC maximum",
                        reference: "RFC 3977 sections 6.1 and 6.1.1 cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::Group,
                        frame: b"211 3 1 2147483648 alt.test\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects article count over RFC maximum",
                        reference: "RFC 3977 sections 6.1 and 6.1.1 cap article-number response fields at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::Group,
                        frame: b"211 2147483648 1 3 alt.test\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects non-empty count larger than high-low window",
                        reference: "RFC 3977 section 6.1.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::Group,
                        frame: b"211 4 1 3 alt.test\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects high below low outside empty-group encoding",
                        reference: "RFC 3977 section 6.1.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::Group,
                        frame: b"211 0 4000 3998 alt.empty\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects zero low water mark outside all-zero empty group",
                        reference: "RFC 3977 sections 3.6 and 6.1.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::Group,
                        frame: b"211 0 0 3 alt.empty\r\n",
                    },
                    ResponseFrameCase {
                        name: "GROUP rejects non-empty summary with zero water marks",
                        reference: "RFC 3977 sections 3.6 and 6.1.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::Group,
                        frame: b"211 1 0 0 alt.test\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects invalid article count argument",
                        reference: "RFC 3977 sections 6.1.2 and 9.4.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 three 1 3 alt.test\r\n1\r\n2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects overlong article count",
                        reference: "RFC 3977 sections 6.1.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListGroup,
                        frame: b"211 12345678901234567 1 3 alt.test\r\n1\r\n2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects count larger than high-low window",
                        reference: "RFC 3977 sections 6.1.1.2 and 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 4 1 3 alt.test\r\n1\r\n2\r\n3\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects extra space between required arguments",
                        reference: "RFC 3977 sections 3.2 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-3.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3  1 3 alt.test\r\n1\r\n2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects non-numeric article line",
                        reference: "RFC 3977 section 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\none\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects zero article number line",
                        reference: "RFC 3977 sections 3.6 and 6.1.2 https://www.rfc-editor.org/rfc/rfc3977#section-3.6",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n0\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects overlong article number line",
                        reference: "RFC 3977 sections 6.1.2 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n12345678901234567\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects out-of-order article number list",
                        reference: "RFC 3977 section 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n2\r\n1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects duplicate article number list row",
                        reference: "RFC 3977 section 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n1\r\n1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects body article below reported low water mark",
                        reference: "RFC 3977 sections 6.1.1.2 and 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 2 4 alt.test\r\n1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects body article above reported high water mark",
                        reference: "RFC 3977 sections 6.1.1.2 and 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 3 1 3 alt.test\r\n4\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LISTGROUP rejects more body rows than estimated available articles",
                        reference: "RFC 3977 sections 6.1.1.2 and 6.1.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.2.2",
                        kind: RequestKind::ListGroup,
                        frame: b"211 1 1 3 alt.test\r\n1\r\n2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS rejects non-message-id article line",
                        reference: "RFC 3977 sections 7.4 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-7.4",
                        kind: RequestKind::NewNews,
                        frame: b"230 list of new articles follows\r\none@alt.test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS rejects empty article line",
                        reference: "RFC 3977 sections 7.4.2 and 9.8 require each NEWNEWS body line to be a message-id https://www.rfc-editor.org/rfc/rfc3977#section-7.4.2",
                        kind: RequestKind::NewNews,
                        frame: b"230 list of new articles follows\r\n\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWNEWS rejects trailing text after message-id",
                        reference: "RFC 3977 sections 7.4.2 and 9.8 require each NEWNEWS body line to be exactly one message-id https://www.rfc-editor.org/rfc/rfc3977#section-7.4.2",
                        kind: RequestKind::NewNews,
                        frame: b"230 list of new articles follows\r\n<one@test> extra\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects invalid group name line",
                        reference: "RFC 3977 section 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.* 3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects invalid posting status token",
                        reference: "RFC 3977 sections 7.6.3 and 9.7 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 3 1 bad\tstatus\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects redirect status with invalid group name",
                        reference: "RFC 6048 section 3.1 https://www.rfc-editor.org/rfc/rfc6048#section-3.1",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 3 1 =alt!target\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects overlong high-water article number",
                        reference: "RFC 3977 sections 7.6.3 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 12345678901234567 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects high-water article number over RFC maximum",
                        reference: "RFC 3977 sections 6.1, 7.6.3, and 9.8 cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 2147483648 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects high below low outside empty-group encoding",
                        reference: "RFC 3977 sections 6.1.1.2 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.empty 3998 4000 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects zero low water mark outside all-zero empty group",
                        reference: "RFC 3977 sections 3.6, 6.1.1.2, and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-6.1.1.2",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.empty 3 0 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects tab field separator",
                        reference: "RFC 3977 sections 7.6.3 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test\t3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE rejects extra active row field",
                        reference: "RFC 3977 sections 7.6.3 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::ListActive,
                        frame: b"215 list of newsgroups follows\r\nalt.test 3 1 y extra\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects non-numeric timestamp",
                        reference: "RFC 3977 section 7.6.4 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.4",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test yesterday admin@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects TAB field separator",
                        reference: "RFC 3977 sections 7.6.4 and 9.6 define ACTIVE.TIMES rows with SPA separators https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test\t1715907600 admin@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects creator text without leading P-CHAR",
                        reference: "RFC 3977 sections 7.6.4 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 \tadmin@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects empty creator field",
                        reference: "RFC 3977 sections 7.6.4 and 9.6 newsgroup-creator = U-TEXT https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 \r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects UTF-8 BOM in creator text",
                        reference: "RFC 3977 sections 3.1, 7.6.4, and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 admin\xef\xbb\xbftest\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST ACTIVE.TIMES rejects DEL in U-TEXT creator",
                        reference: "RFC 3977 sections 7.6.4, 9.6, and 9.8 define U-TEXT from U-CHAR, excluding DEL https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::ListActiveTimes,
                        frame: b"215 information follows\r\nalt.test 1715907600 admin\x7ftest\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS rejects invalid group name line",
                        reference: "RFC 3977 section 7.6.6 https://www.rfc-editor.org/rfc/rfc3977#section-7.6.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.* Synthetic group\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS rejects empty description",
                        reference: "RFC 3977 sections 7.6.6 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test \r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS rejects TAB-only empty description",
                        reference: "RFC 3977 sections 7.6.6 and 9.6 define newsgroup-description as S-TEXT https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test\t\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST NEWSGROUPS rejects description without leading S-CHAR",
                        reference: "RFC 3977 sections 7.6.6 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListNewsgroups,
                        frame: b"215 information follows\r\nalt.test \0Synthetic group\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS rejects malformed active row",
                        reference: "RFC 3977 sections 7.3 and 7.6.3 https://www.rfc-editor.org/rfc/rfc3977#section-7.3",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 3 1 bad\tstatus\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS rejects TAB active row field separator",
                        reference: "RFC 3977 sections 7.3, 7.6.3, and 9.6 use active-groups-list rows with SPA separators https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test\t3 1 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS rejects low-water article number over RFC maximum",
                        reference: "RFC 3977 sections 6.1, 7.3, and 7.6.3 cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 3 2147483648 y\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "NEWGROUPS rejects extra active row field",
                        reference: "RFC 3977 sections 7.3 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::NewGroups,
                        frame: b"231 list of new newsgroups follows\r\nalt.test 3 1 y extra\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects invalid overview field name",
                        reference: "RFC 3977 sections 8.4 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nBad Header:\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects missing required overview fields",
                        reference: "RFC 3977 section 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\n:bytes\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects wrong required field order",
                        reference: "RFC 3977 section 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nFrom:\r\nSubject:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects reversed required metadata order",
                        reference: "RFC 3977 section 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:lines\r\n:bytes\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects optional header without full marker",
                        reference: "RFC 3977 section 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\nXref:\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects leading space before fixed field",
                        reference: "RFC 3977 section 8.4 says the first seven LIST OVERVIEW.FMT lines are exact except for case and have no leading spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\n Subject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects trailing space after fixed field",
                        reference: "RFC 3977 section 8.4 says LIST OVERVIEW.FMT output has no leading or trailing spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject: \r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects trailing space after optional full marker",
                        reference: "RFC 3977 section 8.4 says LIST OVERVIEW.FMT output has no leading or trailing spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.4",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\nXref:full \r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST OVERVIEW.FMT rejects unstuffed dot-prefixed extension metadata",
                        reference: "RFC 3977 sections 3.1.1, 8.4, and 9.6 require dot-prefixed multiline data lines to be dot-stuffed https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1",
                        kind: RequestKind::ListOverviewFmt,
                        frame: b"215 overview format follows\r\nSubject:\r\nFrom:\r\nDate:\r\nMessage-ID:\r\nReferences:\r\n:bytes\r\n:lines\r\n.Xref:full\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects overview field colon suffix",
                        reference: "RFC 3977 section 8.6.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\nSubject:\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects all-headers marker mixed with header names",
                        reference: "RFC 3977 sections 8.6.2 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n:\r\nSubject\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects unstuffed dot-prefixed header name",
                        reference: "RFC 3977 sections 3.1.1 and 8.6.2 require dot-prefixed multiline data lines to be dot-stuffed https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n.Subject\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects leading space before field name",
                        reference: "RFC 3977 section 8.6.2 says LIST HEADERS lines contain field names without leading spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n Subject\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects trailing space after field name",
                        reference: "RFC 3977 section 8.6.2 lists field names without trailing spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\nSubject \r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST HEADERS rejects trailing space after metadata item",
                        reference: "RFC 3977 section 8.6.2 says metadata item names include the leading colon but not trailing spaces https://www.rfc-editor.org/rfc/rfc3977#section-8.6.2",
                        kind: RequestKind::ListHeaders,
                        frame: b"215 headers supported\r\n:bytes \r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS rejects non-numeric priority",
                        reference: "RFC 3977 sections 7.6.5 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\nfirst:*:world\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS rejects invalid wildmat field",
                        reference: "RFC 3977 sections 4.1 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:alt[0-9].*:world\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS rejects distribution token with space",
                        reference: "RFC 3977 sections 7.6.5 and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-9.6",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:*:local world\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "LIST DISTRIB.PATS rejects UTF-8 BOM in distribution token",
                        reference: "RFC 3977 sections 3.1, 7.6.5, and 9.6 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::ListDistribPats,
                        frame: b"215 distribution patterns\r\n1:*:local\xef\xbb\xbfworld\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects invalid capability argument token",
                        reference: "RFC 3977 sections 5.2 and 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-5.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nBAD \0TOKEN\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects UTF-8 BOM in capability argument token",
                        reference: "RFC 3977 sections 3.1, 5.2, and 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nIMPLEMENTATION caf\xef\xbb\xbfbuild\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects reserved line with invalid token",
                        reference: "RFC 3977 sections 3.3.1 and 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-3.3.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\n1RESERVED bad\0token\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects missing first VERSION line",
                        reference: "RFC 3977 sections 9.4.3 and 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nREADER\r\nVERSION 2\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects duplicate capability label",
                        reference: "RFC 3977 section 5.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nreader\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects duplicate VERSION capability",
                        reference: "RFC 3977 section 5.2.2 https://www.rfc-editor.org/rfc/rfc3977#section-5.2.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nVersion 3\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects zero version number",
                        reference: "RFC 3977 section 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 0\r\nREADER\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects READER capability argument",
                        reference: "RFC 3977 section 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nREADER extra\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects LIST without keyword arguments",
                        reference: "RFC 3977 section 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nLIST\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects OVER unknown argument",
                        reference: "RFC 3977 section 9.5 https://www.rfc-editor.org/rfc/rfc3977#section-9.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nOVER RANGE\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects STARTTLS capability argument",
                        reference: "RFC 4642 sections 3.2 and 6 https://www.rfc-editor.org/rfc/rfc4642#section-3.2",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nSTARTTLS available\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects STREAMING capability argument",
                        reference: "RFC 4644 sections 3.4 and 6 https://www.rfc-editor.org/rfc/rfc4644#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nSTREAMING feed\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects malformed AUTHINFO argument",
                        reference: "RFC 4643 sections 2.1 and 3.4 https://www.rfc-editor.org/rfc/rfc4643#section-2.1",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nAUTHINFO USER BAD\0TOKEN\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects unknown AUTHINFO variant",
                        reference: "RFC 4643 section 3.4 defines authinfo-variant as USER or SASL https://www.rfc-editor.org/rfc/rfc4643#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nAUTHINFO USER FUTURE-AUTH\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects PASS AUTHINFO variant",
                        reference: "RFC 4643 section 3.4 advertises USER/PASS authentication with the USER variant only https://www.rfc-editor.org/rfc/rfc4643#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nAUTHINFO PASS\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects SASL without mechanisms",
                        reference: "RFC 4643 sections 3.4 and 3.5 https://www.rfc-editor.org/rfc/rfc4643#section-3.4",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nSASL\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "CAPABILITIES rejects malformed SASL mechanism",
                        reference: "RFC 4643 sections 3.4 and 3.5 https://www.rfc-editor.org/rfc/rfc4643#section-3.5",
                        kind: RequestKind::Capabilities,
                        frame: b"101 Capability list:\r\nVERSION 2\r\nSASL plain PLAIN.TEST ABCDEFGHIJKLMNOPQRSTU\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects UTF-8 BOM in U-CHAR text",
                        reference: "RFC 3977 sections 3.1, 7.2, and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-3.1",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\nCommands\xef\xbb\xbf include CAPABILITIES\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HELP rejects DEL in U-CHAR text",
                        reference: "RFC 3977 sections 7.2, 9.4.3, and 9.8 define U-CHAR without DEL https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Help,
                        frame: b"100 help follows\r\nCommands\x7f include CAPABILITIES\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "DATE rejects DEL in trailing U-CHAR comment",
                        reference: "RFC 3977 sections 7.1, 9.4.1, and 9.8 define response text from U-CHAR without DEL https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Date,
                        frame: b"111 20260602120000 clock\x7fcomment\r\n",
                    },
                    ResponseFrameCase {
                        name: "QUIT rejects DEL in generic response text",
                        reference: "RFC 3977 sections 5.4, 9.4.1, and 9.8 define response text from U-CHAR without DEL https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Quit,
                        frame: b"205 closing\x7fconnection\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects body row without tab-separated overview fields",
                        reference: "RFC 3977 section 8.3.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.1",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1 Subject without tabs\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects omitted required overview fields",
                        reference: "RFC 3977 section 8.3.2 says the first eight overview fields are mandatory https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject only\r\n2\tSubject\tfrom@test\tdate\t<two@test>\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects out-of-order overview rows",
                        reference: "RFC 3977 section 8.3.2 requires overview lines sorted in numerical order of article number https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n2\tSubject\tfrom@test\tdate\t<two@test>\t\t2\t2\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects unlabeled optional overview field",
                        reference: "RFC 3977 sections 8.3.2 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\toptional without label\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects overlong article number",
                        reference: "RFC 3977 sections 8.3.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n12345678901234567\tSubject\tfrom@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects article number over RFC maximum",
                        reference: "RFC 3977 sections 6.1 and 8.3.1 cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n2147483648\tSubject\tfrom@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects labeled bytes metadata field",
                        reference: "RFC 3977 sections 8.1.1 and 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\tbytes 1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "OVER rejects NUL in mandatory hdr-content",
                        reference: "RFC 3977 sections 8.3.2, 9.4.3, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Over,
                        frame: b"224 overview follows\r\n1\tSubject\0bad\tfrom@test\tdate\t<one@test>\t\t1\t1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER rejects body row without numeric article number",
                        reference: "RFC 2980 section 2.8 https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\none\tSubject\tfrom@test\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER rejects missing legacy overview fields",
                        reference: "RFC 2980 section 2.8 requires subject, author, date, message-id, references, byte count, and line count https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER rejects omitted trailing byte and line fields",
                        reference: "RFC 2980 section 2.8 requires null fields instead of omitted required fields https://www.rfc-editor.org/rfc/rfc2980#section-2.8",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\trefs\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER rejects labeled lines metadata field",
                        reference: "RFC 2980 section 2.8 and RFC 3977 sections 8.1.2 and 8.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-8.3.2",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\tlines 1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XOVER rejects NUL in optional hdr-content",
                        reference: "RFC 3977 sections 8.3.2, 9.4.3, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Xover,
                        frame: b"224 overview follows\r\n1\tSubject\tfrom@test\tdate\t<one@test>\t\t1\t1\tXref: value\0bad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR rejects tab separator before header value",
                        reference: "RFC 3977 section 8.5.1 https://www.rfc-editor.org/rfc/rfc3977#section-8.5.1",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1\tvalue\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR rejects TAB inside hdr-content",
                        reference: "RFC 3977 sections 8.5.1 and 9.4.3 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1 value\tbad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR rejects NUL inside hdr-content",
                        reference: "RFC 3977 sections 8.5.1, 9.4.3, and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.4.3",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n1 value\0bad\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR rejects overlong article number",
                        reference: "RFC 3977 sections 8.5.1 and 9.8 https://www.rfc-editor.org/rfc/rfc3977#section-9.8",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n12345678901234567 value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "HDR rejects article number over RFC maximum",
                        reference: "RFC 3977 sections 6.1 and 8.5.1 cap article numbers at 2,147,483,647 https://www.rfc-editor.org/rfc/rfc3977#section-6.1",
                        kind: RequestKind::Hdr,
                        frame: b"225 headers follow\r\n2147483648 value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR rejects body row without numeric article number",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"221 headers follow\r\none value\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR rejects missing space before header value",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"221 headers follow\r\n1\r\n.\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR rejects HDR-specific 423 error",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"423 no article with that number\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK rejects success response without message-id",
                        reference: "RFC 4644 section 2.4.1 https://www.rfc-editor.org/rfc/rfc4644#section-2.4.1",
                        kind: RequestKind::Check,
                        frame: b"238 send article to be transferred\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK rejects retry error without message-id",
                        reference: "RFC 4644 section 2.4.1 https://www.rfc-editor.org/rfc/rfc4644#section-2.4.1",
                        kind: RequestKind::Check,
                        frame: b"431 transfer not possible; try again later\r\n",
                    },
                    ResponseFrameCase {
                        name: "CHECK rejects not-wanted error without valid message-id",
                        reference: "RFC 4644 section 2.4.1 https://www.rfc-editor.org/rfc/rfc4644#section-2.4.1",
                        kind: RequestKind::Check,
                        frame: b"438 check@test article not wanted\r\n",
                    },
                    ResponseFrameCase {
                        name: "TAKETHIS rejects malformed success response message-id",
                        reference: "RFC 4644 section 2.5.1 https://www.rfc-editor.org/rfc/rfc4644#section-2.5.1",
                        kind: RequestKind::TakeThis,
                        frame: b"239 take@test article transferred ok\r\n",
                    },
                    ResponseFrameCase {
                        name: "TAKETHIS rejects error response without message-id",
                        reference: "RFC 4644 section 2.5.1 https://www.rfc-editor.org/rfc/rfc4644#section-2.5.1",
                        kind: RequestKind::TakeThis,
                        frame: b"439 transfer rejected; do not retry\r\n",
                    },
                    ResponseFrameCase {
                        name: "POST rejects IHAVE continuation",
                        reference: "RFC 3977 sections 6.3.1 and 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3",
                        kind: RequestKind::Post,
                        frame: b"335 send it\r\n",
                    },
                    ResponseFrameCase {
                        name: "IHAVE rejects POST continuation",
                        reference: "RFC 3977 sections 6.3.1 and 6.3.2 https://www.rfc-editor.org/rfc/rfc3977#section-6.3",
                        kind: RequestKind::Ihave,
                        frame: b"340 send article\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO PASS rejects USER challenge",
                        reference: "RFC 4643 section 2.1 https://www.rfc-editor.org/rfc/rfc4643#section-2.1",
                        kind: RequestKind::AuthInfoPass,
                        frame: b"381 password required\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL 283 rejects zero-length challenge marker",
                        reference: "RFC 4643 sections 3.3 and 4 https://www.rfc-editor.org/rfc/rfc4643#section-3.3",
                        kind: RequestKind::AuthInfo,
                        frame: b"283 =\r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL 383 rejects missing challenge argument",
                        reference: "RFC 4643 sections 3.3 and 4 https://www.rfc-editor.org/rfc/rfc4643#section-3.3",
                        kind: RequestKind::AuthInfo,
                        frame: b"383 \r\n",
                    },
                    ResponseFrameCase {
                        name: "AUTHINFO SASL rejects malformed challenge before trailing comment",
                        reference: "RFC 4643 sections 3.3 and 3.5 https://www.rfc-editor.org/rfc/rfc4643#section-3.3",
                        kind: RequestKind::AuthInfo,
                        frame: b"383 bad*base64 challenge\r\n",
                    },
                    ResponseFrameCase {
                        name: "XHDR rejects HDR response code",
                        reference: "RFC 2980 section 2.6 https://www.rfc-editor.org/rfc/rfc2980#section-2.6",
                        kind: RequestKind::Xhdr,
                        frame: b"225 headers follow\r\n1 subject\r\n.\r\n",
                    },
                ]);
            }
        }
    }

    #[tokio::test]
    async fn pending_write_flushes_when_full_and_writes_oversized_directly() {
        let mut sink = tokio::io::sink();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);
        assert_eq!(pending.capacity_for_test(), DEFAULT_PENDING_WRITE_BYTES);
        let first = vec![b'a'; DEFAULT_PENDING_WRITE_BYTES - 16];
        let second = vec![b'b'; 32];
        pending.push(&mut sink, &first).await.unwrap();
        assert_eq!(pending.len(), first.len());
        assert_eq!(pending.capacity_for_test(), DEFAULT_PENDING_WRITE_BYTES);
        pending.push(&mut sink, &second).await.unwrap();
        assert_eq!(pending.len(), second.len());
        assert_eq!(pending.capacity_for_test(), DEFAULT_PENDING_WRITE_BYTES);

        let huge = vec![b'c'; DEFAULT_PENDING_WRITE_BYTES + 1];
        pending.push(&mut sink, &huge).await.unwrap();
        assert_eq!(pending.len(), 0);
        assert_eq!(pending.capacity_for_test(), DEFAULT_PENDING_WRITE_BYTES);
    }

    #[tokio::test]
    async fn pending_write_handles_pending_writer() {
        let mut writer = PendingOnceWriter::default();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);

        pending
            .push(&mut writer, b"CAPABILITIES\r\n")
            .await
            .unwrap();
        pending.flush(&mut writer).await.unwrap();
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();

        assert_eq!(pending.len(), 0);
        assert_eq!(writer.written, b"CAPABILITIES\r\n".len());
    }

    #[tokio::test]
    async fn pending_write_vectors_pending_prefix_with_large_response() {
        let mut writer = VectoredWriter::default();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);

        pending.push(&mut writer, DATE_RESPONSE).await.unwrap();
        pending
            .write_with_response(&mut writer, b"220 large response\r\nbody\r\n.\r\n")
            .await
            .unwrap();

        assert_eq!(pending.len(), 0);
        assert_eq!(writer.vectored_writes, 1);
        assert_eq!(writer.write_calls, 1);
        assert_eq!(
            writer.bytes,
            [DATE_RESPONSE, b"220 large response\r\nbody\r\n.\r\n"].concat()
        );
    }

    #[tokio::test]
    async fn message_id_article_response_vectors_prebuilt_payload_and_matches_full_builder() {
        let config = ServerConfig::from_args(test_args());
        let message_id = MessageId::from_borrowed("<bench.123@nntpbench.local>").unwrap();
        let mut expected_buffer = Vec::new();
        let expected =
            build_message_id_article_response_into(&mut expected_buffer, &message_id, &config)
                .to_vec();

        let mut writer = VectoredWriter::default();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);
        let mut response_buffer = Vec::new();
        let mut stats = SessionStats::default();
        write_message_id_article_response(
            &mut writer,
            &NoopCork,
            &mut pending,
            &mut response_buffer,
            &message_id,
            &config,
            &mut stats,
        )
        .await
        .unwrap();

        assert_eq!(writer.bytes, expected);
        assert_eq!(stats.bytes_sent, expected.len() as u64);
        assert_eq!(pending.len(), 0);
        assert_eq!(writer.vectored_writes, 1);
    }

    #[test]
    fn pending_write_hot_path_does_not_allocate() {
        let pool = PendingWritePool::new(DEFAULT_PENDING_WRITE_BYTES, 1);
        let oversized = vec![b'x'; DEFAULT_PENDING_WRITE_BYTES + 1];
        let pending = pool.acquire();
        let mut sink = tokio::io::sink();

        assert_no_allocations("pending write hot path", move || {
            let mut pending = pending;
            poll_to_completion(pending.push(&mut sink, DATE_RESPONSE)).unwrap();
            poll_to_completion(pending.flush(&mut sink)).unwrap();
            poll_to_completion(pending.write_with_response(&mut sink, &oversized)).unwrap();
        });
    }

    #[tokio::test]
    async fn pending_write_pool_reuses_returned_buffer() {
        let pool = PendingWritePool::new(4096, 1);
        assert_eq!(pool.available_for_test(), 0);

        let first_ptr = {
            let mut pending = pool.acquire();
            let ptr = pending.buffer_ptr_for_test();
            pending
                .push(&mut tokio::io::sink(), DATE_RESPONSE)
                .await
                .unwrap();
            assert_eq!(pool.available_for_test(), 0);
            ptr
        };

        assert_eq!(pool.available_for_test(), 1);

        let pending = pool.acquire();
        assert_eq!(pool.available_for_test(), 0);
        assert_eq!(pending.capacity_for_test(), 4096);
        assert_eq!(pending.len(), 0);
        assert_eq!(pending.buffer_ptr_for_test(), first_ptr);
    }

    #[test]
    fn generated_response_buffer_pool_reuses_returned_buffer() {
        let pool = GeneratedResponseBufferPool::new(4096, 1);
        assert_eq!(pool.available_for_test(), 0);

        let first_ptr = {
            let mut response = pool.acquire();
            let ptr = response.buffer_ptr_for_test();
            response.extend_from_slice(BODY_RESPONSE_PREFIX);
            assert_eq!(pool.available_for_test(), 0);
            ptr
        };

        assert_eq!(pool.available_for_test(), 1);

        let response = pool.acquire();
        assert_eq!(pool.available_for_test(), 0);
        assert_eq!(response.capacity_for_test(), 4096);
        assert_eq!(response.len(), 0);
        assert_eq!(response.buffer_ptr_for_test(), first_ptr);
    }

    #[test]
    fn generated_response_buffer_pool_drops_mismatched_capacity() {
        let pool = GeneratedResponseBufferPool::new(4096, 1);
        assert_eq!(pool.available_for_test(), 0);

        {
            let mut response = pool.acquire();
            response.reserve_exact(4097);
            assert!(response.capacity_for_test() > 4096);
        }

        assert_eq!(pool.available_for_test(), 0);
    }

    #[tokio::test]
    async fn handle_command_reports_large_response_write_error() {
        let mut args = test_args();
        args.article_bytes = DEFAULT_PENDING_WRITE_BYTES + BODY_LINE.len();
        let config = ServerConfig::from_args(args);
        let mut stats = SessionStats::default();
        let mut pending = PendingWrite::new(DEFAULT_PENDING_WRITE_BYTES);
        let mut article_path = PathBuf::new();
        let mut session_state = SessionState {
            group_selected: true,
            selected_group: Some(SelectedGroup::Fixture(FixtureGroup::AltTest)),
            current_article: Some(1),
        };
        let mut writer = FailingWriter;
        let command = ParsedCommand {
            kind: RequestKind::Article,
            article_id: Some(1),
            line_slot: 0,
            message_id: None,
            syntax_error: false,
            authinfo_sasl_base64_error: false,
            has_transfer_body: false,
            line_too_long: false,
        };
        let mut session_rng = SessionRng::new(1);
        let mut response_buffer = Vec::with_capacity(1024);
        let mut aux_response_buffer = Vec::with_capacity(512);
        let err = handle_command(
            &command,
            None,
            &config,
            &mut stats,
            &mut writer,
            &NoopCork,
            &mut pending,
            &mut article_path,
            &mut session_state,
            &mut session_rng,
            &mut response_buffer,
            &mut aux_response_buffer,
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn fixed_command_reader_handles_split_line_and_closed_sender() {
        let server = ChunkedRead::new(&[b"ART".as_slice(), b"ICLE 1\r\nBODY 2\r\n".as_slice()]);
        let mut reader = BufReader::with_capacity(32, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();
        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                4
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::Article, RequestKind::Body]
        );
        assert!(
            !read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                4
            )
            .await
            .unwrap()
        );
    }

    #[tokio::test]
    async fn read_command_batch_reports_reader_error() {
        let mut reader = BufReader::with_capacity(32, FailingRead);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        let err = read_command_batch(
            &mut reader,
            &mut command_buf,
            Some(&mut command_lines),
            &mut command_batch,
            1,
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[derive(Default)]
    struct PendingOnceWriter {
        pending_once: bool,
        written: usize,
    }

    #[derive(Default)]
    struct VectoredWriter {
        write_calls: usize,
        vectored_writes: usize,
        bytes: Vec<u8>,
    }

    struct FailingWriter;

    impl tokio::io::AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "fail")))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for PendingOnceWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.pending_once {
                self.pending_once = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            self.written += buf.len();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for VectoredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_calls += 1;
            self.bytes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.write_calls += 1;
            self.vectored_writes += 1;
            let mut written = 0;
            for buf in bufs {
                self.bytes.extend_from_slice(buf);
                written += buf.len();
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ChunkedRead {
        chunks: Vec<&'static [u8]>,
        index: usize,
    }

    struct FailingRead;

    impl tokio::io::AsyncRead for FailingRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "fail")))
        }
    }

    impl ChunkedRead {
        fn new(chunks: &[&'static [u8]]) -> Self {
            Self {
                chunks: chunks.to_vec(),
                index: 0,
            }
        }
    }

    impl tokio::io::AsyncRead for ChunkedRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(chunk) = self.chunks.get(self.index).copied() else {
                return Poll::Ready(Ok(()));
            };
            self.index += 1;
            buf.put_slice(chunk);
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn generated_responses_are_multiline_terminated() {
        let body = generate_body(1024);
        let article = generate_article(2048, &body);

        assert!(body.starts_with(b"222 "));
        assert!(article.starts_with(b"220 "));
        assert!(body.ends_with(b"\r\n.\r\n"));
        assert!(article.ends_with(b"\r\n.\r\n"));
        assert!(
            article
                .windows(b"\r\n\r\n".len())
                .any(|window| window == b"\r\n\r\n")
        );
    }

    #[test]
    fn generated_multiline_payload_avoids_false_dot_candidates() {
        let body = generate_body(4096);
        let body_content = body_payload(&body);
        assert!(!body_content.contains(&b'.'));

        let article = generate_article(8192, &body);
        let header_end = memchr::memmem::find(&article, b"\r\n\r\n").unwrap() + b"\r\n\r\n".len();
        let article_content = strip_dot_terminator_suffix(&article[header_end..]).unwrap();
        assert!(!article_content.contains(&b'.'));
    }

    #[test]
    fn generated_responses_are_near_target_size() {
        let body = generate_body(4096);
        let article = generate_article(8192, &body);

        assert!(body.len() >= 4096);
        assert!(body.len() < 4096 + BODY_LINE.len() + TERMINATOR.len());
        assert!(article.len() >= 8192);
        assert!(article.len() < 8192 + BODY_LINE.len() + TERMINATOR.len());
    }

    #[test]
    fn generated_responses_handle_tiny_targets_and_existing_crlf() {
        let body = generate_body(0);
        let article = generate_article(0, &body);
        assert!(body.ends_with(b"\r\n.\r\n"));
        assert!(article.ends_with(b"\r\n.\r\n"));

        let mut already_crlf = b"222 body follows\r\n".to_vec();
        ensure_terminated(&mut already_crlf);
        assert!(already_crlf.ends_with(b"222 body follows\r\n.\r\n"));

        let mut exact = Vec::new();
        append_repeated_payload(&mut exact, b"abc\r\n", 2);
        assert!(exact.is_empty());
    }

    #[test]
    fn body_payload_skips_first_status_line_or_returns_whole_input() {
        assert_eq!(body_payload(b"222 body follows\r\npayload"), b"payload");
        assert_eq!(
            body_payload(b"payload-without-crlf"),
            b"payload-without-crlf"
        );
        assert_eq!(
            body_payload(b"222 body follows\r\npayload\r\n.\r\n"),
            b"payload\r\n"
        );
    }

    #[test]
    fn server_config_clamps_pipeline_depth_and_keeps_responses() {
        let mut low = test_args();
        low.max_pipeline_depth = 0;
        let config = ServerConfig::from_args(low);
        assert_eq!(config.max_pipeline_depth, 1);
        assert_eq!(config.body_bytes, 1024);
        assert_eq!(config.article_bytes, 2048);

        let mut high = test_args();
        high.max_pipeline_depth = 4096;
        high.socket_recv_buffer = 4096;
        high.socket_send_buffer = 8192;
        let config = ServerConfig::from_args(high);
        assert_eq!(config.max_pipeline_depth, 1024);
        assert_eq!(config.socket_recv_buffer, 4096);
        assert_eq!(config.socket_send_buffer, 8192);
    }

    #[test]
    fn stats_snapshot_and_rates_reflect_counters() {
        let stats = Stats::default();
        stats.accepted_connections.store(2, Ordering::Relaxed);
        stats.refused_connections.store(1, Ordering::Relaxed);
        stats.active_connections.store(3, Ordering::Relaxed);
        stats.commands.store(4, Ordering::Relaxed);
        stats.pipeline_batches.store(5, Ordering::Relaxed);
        stats.article_requests.store(6, Ordering::Relaxed);
        stats.body_requests.store(7, Ordering::Relaxed);
        stats.bytes_sent.store(8, Ordering::Relaxed);
        stats.errors.store(9, Ordering::Relaxed);

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.accepted_connections, 2);
        assert_eq!(snapshot.refused_connections, 1);
        assert_eq!(snapshot.active_connections, 3);
        assert_eq!(snapshot.commands, 4);
        assert_eq!(snapshot.pipeline_batches, 5);
        assert_eq!(snapshot.article_requests, 6);
        assert_eq!(snapshot.body_requests, 7);
        assert_eq!(snapshot.bytes_sent, 8);
        assert_eq!(snapshot.errors, 9);
        assert_eq!(rate(10, 2.0), 5.0);
        snapshot.print("test", stats.started, None);
        snapshot.print("test", stats.started, Some(snapshot));
        stats.print_snapshot("test");
    }

    #[test]
    fn segment_parsing_normalizes_msgids_and_selects_by_stride() {
        let path = write_temp_segments("normalize", "1\tbare@test\n2\t<wrapped@test>\n");
        let segments = read_segments(&path).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(
            segment_for_request(&segments, 0, 2, 0).as_str(),
            "<bare@test>"
        );
        assert_eq!(
            segment_for_request(&segments, 1, 2, 0).as_str(),
            "<wrapped@test>"
        );
    }
    #[test]
    fn segment_parsing_preserves_declared_sizes() {
        let path = write_temp_segments("declared-size", "42\tsegment@test\n");
        let segments = read_segments(&path).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(segments.declared_size(0), 42);
        let invalid_path = write_temp_segments("invalid-size", "not-a-size\tsegment@test\n");
        let error = read_segments(&invalid_path).unwrap_err();
        fs::remove_file(invalid_path).unwrap();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn client_request_for_command_uses_message_ids_without_selected_group() {
        let article =
            client_request_for_command(42, 0, ClientCommandMix::Article, false, None, 0, 1)
                .unwrap();
        let body =
            client_request_for_command(7, 0, ClientCommandMix::Body, false, None, 0, 1).unwrap();
        let alternate_article =
            client_request_for_command(1, 0, ClientCommandMix::Alternate, false, None, 0, 1)
                .unwrap();
        let alternate_body =
            client_request_for_command(2, 0, ClientCommandMix::Alternate, false, None, 0, 1)
                .unwrap();

        assert_eq!(article.kind(), RequestKind::Article);
        assert_eq!(
            article.message_id().map(MessageId::as_str),
            Some("<bench.42@nntpbench.local>")
        );
        assert_eq!(
            article
                .article_ref()
                .and_then(ArticleRef::message_id)
                .map(MessageId::as_str),
            Some("<bench.42@nntpbench.local>")
        );
        assert_eq!(body.kind(), RequestKind::Body);
        assert_eq!(
            body.message_id().map(MessageId::as_str),
            Some("<bench.7@nntpbench.local>")
        );
        assert_eq!(
            body.article_ref()
                .and_then(ArticleRef::message_id)
                .map(MessageId::as_str),
            Some("<bench.7@nntpbench.local>")
        );
        assert_eq!(alternate_article.kind(), RequestKind::Article);
        assert_eq!(
            alternate_article.message_id().map(MessageId::as_str),
            Some("<bench.1@nntpbench.local>")
        );
        assert_eq!(
            alternate_article
                .article_ref()
                .and_then(ArticleRef::message_id)
                .map(MessageId::as_str),
            Some("<bench.1@nntpbench.local>")
        );
        assert_eq!(alternate_body.kind(), RequestKind::Body);
        assert_eq!(
            alternate_body.message_id().map(MessageId::as_str),
            Some("<bench.2@nntpbench.local>")
        );
        assert_eq!(
            alternate_body
                .article_ref()
                .and_then(ArticleRef::message_id)
                .map(MessageId::as_str),
            Some("<bench.2@nntpbench.local>")
        );
    }

    #[test]
    fn client_request_for_command_uses_numeric_refs_only_with_selected_group() {
        let article =
            client_request_for_command(42, 0, ClientCommandMix::Article, true, None, 0, 1).unwrap();
        let body =
            client_request_for_command(7, 0, ClientCommandMix::Body, true, None, 0, 1).unwrap();

        assert_eq!(article.kind(), RequestKind::Article);
        assert_eq!(article.article_ref(), Some(&ArticleRef::Number(42)));
        assert!(article.message_id().is_none());
        assert_eq!(body.kind(), RequestKind::Body);
        assert_eq!(body.article_ref(), Some(&ArticleRef::Number(7)));
        assert!(body.message_id().is_none());
    }

    #[test]
    fn client_request_for_command_keeps_message_ids_for_segments_and_zero_id() {
        let path = write_temp_segments("client-request", "1\tsegment@test\n2\tbody@test\n");
        let segments = read_segments(&path).unwrap();
        fs::remove_file(path).unwrap();

        let segmented = client_request_for_command(
            11,
            0,
            ClientCommandMix::Article,
            false,
            Some(&segments),
            0,
            1,
        )
        .unwrap();
        let segmented_body =
            client_request_for_command(12, 1, ClientCommandMix::Body, false, Some(&segments), 0, 1)
                .unwrap();
        let zero_article =
            client_request_for_command(0, 0, ClientCommandMix::Article, false, None, 0, 1).unwrap();
        let zero_body =
            client_request_for_command(0, 0, ClientCommandMix::Body, false, None, 0, 1).unwrap();
        let zero_alternate =
            client_request_for_command(0, 0, ClientCommandMix::Alternate, false, None, 0, 1)
                .unwrap();

        assert_eq!(
            segmented.message_id().map(MessageId::as_str),
            Some("<segment@test>")
        );
        assert_eq!(
            segmented_body.message_id().map(MessageId::as_str),
            Some("<body@test>")
        );
        assert_eq!(
            zero_article.message_id().map(MessageId::as_str),
            Some("<bench.0@nntpbench.local>")
        );
        assert_eq!(
            zero_body.message_id().map(MessageId::as_str),
            Some("<bench.0@nntpbench.local>")
        );
        assert_eq!(zero_alternate.kind(), RequestKind::Body);
        assert_eq!(
            zero_alternate.message_id().map(MessageId::as_str),
            Some("<bench.0@nntpbench.local>")
        );
    }

    #[tokio::test]
    async fn binds_ipv4_listener_and_rejects_duplicate_bind() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(addr.is_ipv4());
        assert!(bind_listener(addr, 16, false).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn binds_reuse_port_listener_on_unix() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, true).unwrap();
        assert!(listener.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn bind_listener_selects_ipv6_domain() {
        let _ = bind_listener("[::1]:0".parse().unwrap(), 16, false);
    }

    #[test]
    fn socket_buffer_size_rejects_values_too_large_for_tcp_socket() {
        assert_eq!(socket_buffer_size_u32(4096).unwrap(), 4096);
        assert_eq!(
            socket_buffer_size_u32(u32::MAX as usize + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[tokio::test]
    async fn optimize_server_socket_accepts_high_throughput_buffers() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr);
        let accepted = listener.accept();
        let (client, accepted) = tokio::join!(client, accepted);
        let _client = client.unwrap();
        let (server, _) = accepted.unwrap();

        let mut args = test_args();
        args.socket_recv_buffer = 4096;
        args.socket_send_buffer = 4096;
        let config = ServerConfig::from_args(args);
        optimize_server_socket(&server, &config).unwrap();

        let mut args = test_args();
        args.nodelay = false;
        args.socket_recv_buffer = 0;
        args.socket_send_buffer = 0;
        let config = ServerConfig::from_args(args);
        optimize_server_socket(&server, &config).unwrap();
    }

    #[tokio::test]
    async fn read_greeting_reports_eof_and_overlong_greeting() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = read_greeting(&mut client).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        server.await.unwrap();

        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let greeting = vec![b'x'; protocol::MAX_INITIAL_RESPONSE_LINE_BYTES + 1];
            stream.write_all(&greeting).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = read_greeting(&mut client).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn read_greeting_accepts_exact_rfc_initial_line_limit() {
        // RFC 3977 section 3.1 permits a response initial line of exactly
        // 512 octets, including the terminating CRLF.
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = Vec::from(b"201 ".as_slice());
            greeting.resize(protocol::MAX_INITIAL_RESPONSE_LINE_BYTES - 2, b'x');
            greeting.extend_from_slice(b"\r\n");
            stream.write_all(&greeting).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        read_greeting(&mut client).await.unwrap();
        server.await.unwrap();
    }

    async fn read_greeting_result_for(greeting: &'static [u8]) -> io::Result<()> {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(greeting).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = read_greeting(&mut client).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn rfc3977_compliance_read_greeting_status_matrix() {
        // RFC 3977 section 5.1 allows only 200, 201, 400, and 502 as initial
        // connection greeting codes. 200 and 201 are service-ready states;
        // 400 and 502 require the server to close and must not be treated as
        // a usable client connection. Sections 9.4.1 and 9.8 define greeting
        // response text as optional U-CHAR text after the status code:
        // https://www.rfc-editor.org/rfc/rfc3977#section-5.1
        // https://www.rfc-editor.org/rfc/rfc3977#section-9.4.1
        for greeting in [
            b"200\r\n".as_slice(),
            b"200 service ready, posting allowed\r\n".as_slice(),
            b"200 service ready\twith tab\r\n".as_slice(),
            b"201 service ready, posting prohibited\r\n".as_slice(),
            b"201 service ready caf\xc3\xa9\r\n".as_slice(),
        ] {
            read_greeting_result_for(greeting).await.unwrap();
        }

        for greeting in [
            b"400 service temporarily unavailable\r\n".as_slice(),
            b"502 service permanently unavailable\r\n".as_slice(),
        ] {
            let err = read_greeting_result_for(greeting).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{greeting:?}");
        }

        for greeting in [
            b"100 help follows\r\n".as_slice(),
            b"205 closing connection\r\n".as_slice(),
            b"500 unknown command\r\n".as_slice(),
            b"999 invalid response class\r\n".as_slice(),
            b"ready\r\n".as_slice(),
            b"201 ready caf\xe9\r\n".as_slice(),
            b"201 ready\x7fwith DEL\r\n".as_slice(),
            b"201 ready\xef\xbb\xbfwith BOM\r\n".as_slice(),
        ] {
            let err = read_greeting_result_for(greeting).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{greeting:?}");
        }
    }

    #[tokio::test]
    async fn read_greeting_rejects_malformed_crlf_recovery() {
        // RFC 3977 section 3.1 defines response lines as CRLF-terminated. A greeting
        // with bare LF, bare CR, or malformed CR before a later CRLF must fail at the
        // malformed byte instead of resynchronizing:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
        for greeting in [
            b"201 nntpbench mock server ready\n".as_slice(),
            b"201 nntpbench mock server ready\r later\r\n".as_slice(),
            b"201 nntpbench mock server ready\r\r\n".as_slice(),
        ] {
            let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(greeting).await.unwrap();
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let err = read_greeting(&mut client).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{greeting:?}");
            server.await.unwrap();
        }
    }

    #[test]
    fn client_request_for_command_uses_message_id_after_numeric_article_range() {
        let request = client_request_for_command(
            protocol::MAX_ARTICLE_NUMBER + 1,
            0,
            ClientCommandMix::Article,
            false,
            None,
            0,
            1,
        )
        .unwrap();

        match request {
            Request::Article { article_ref } => assert_eq!(
                article_ref.message_id().map(MessageId::as_str),
                Some("<bench.2147483648@nntpbench.local>")
            ),
            other => panic!("expected message-id ARTICLE fallback, got {other:?}"),
        }

        let request = client_request_for_command(
            protocol::MAX_ARTICLE_NUMBER + 2,
            0,
            ClientCommandMix::Body,
            false,
            None,
            0,
            1,
        )
        .unwrap();

        match request {
            Request::Body { article_ref } => assert_eq!(
                article_ref.message_id().map(MessageId::as_str),
                Some("<bench.2147483649@nntpbench.local>")
            ),
            other => panic!("expected message-id BODY fallback, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn fetch_response_uses_client_connection_path() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = stream.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"BODY <client-fetch@test>\r\n");

            stream
                .write_all(b"222 1 <client-fetch@test> body follows\r\nbody payload\r\n.\r\n")
                .await
                .unwrap();
        });

        let mut args = test_fetch_args();
        args.connect = addr;
        args.request = Some(FetchRequestKind::Body);
        args.message_id = Some("client-fetch@test".to_string());
        args.read_buffer_bytes = 64;

        let response = fetch_response(&args).await.unwrap();
        let article = response.parse_article().unwrap();

        assert_eq!(response.kind(), RequestKind::Body);
        assert_eq!(response.status().as_u16(), 222);
        assert_eq!(article.message_id.as_str(), "<client-fetch@test>");
        assert_eq!(article.body.as_deref(), Some(&b"body payload\r\n"[..]));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_head_and_stat_requests() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut head_stream, _) = listener.accept().await.unwrap();
            head_stream.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut first = [0_u8; 128];
            let read = head_stream.read(&mut first).await.unwrap();
            assert_eq!(&first[..read], b"HEAD <client-head@test>\r\n");
            head_stream
                .write_all(b"221 1 <client-head@test> article retrieved\r\nSubject: Head\r\n.\r\n")
                .await
                .unwrap();

            let (mut stat_stream, _) = listener.accept().await.unwrap();
            stat_stream.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut second = [0_u8; 128];
            let read = stat_stream.read(&mut second).await.unwrap();
            assert_eq!(&second[..read], b"STAT <client-stat@test>\r\n");
            stat_stream
                .write_all(b"223 1 <client-stat@test> article retrieved\r\n")
                .await
                .unwrap();
        });

        let mut head_args = test_fetch_args();
        head_args.connect = addr;
        head_args.request = Some(FetchRequestKind::Head);
        head_args.message_id = Some("client-head@test".to_string());
        let head = fetch_response(&head_args).await.unwrap();
        assert_eq!(head.kind(), RequestKind::Head);
        assert_eq!(head.status().as_u16(), 221);

        let mut stat_args = test_fetch_args();
        stat_args.connect = addr;
        stat_args.request = Some(FetchRequestKind::Stat);
        stat_args.message_id = Some("client-stat@test".to_string());
        let stat = fetch_response(&stat_args).await.unwrap();
        assert_eq!(stat.kind(), RequestKind::Stat);
        assert_eq!(stat.status().as_u16(), 223);
        assert_eq!(
            stat.parse_article().unwrap().message_id.as_str(),
            "<client-stat@test>"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_session_supports_head_and_stat_requests() {
        let config = test_config();
        let (output, stats) = run_session_with_input(
            config,
            b"HEAD <client-head@test>\r\nSTAT <client-stat@test>\r\n",
        )
        .await;

        let head_id = MessageId::from_borrowed("<client-head@test>").unwrap();
        let stat_id = MessageId::from_borrowed("<client-stat@test>").unwrap();
        let mut head_response = Vec::new();
        let mut stat_response = Vec::new();
        let head_response = build_message_id_head_response_into(&mut head_response, &head_id);
        let stat_response = build_message_id_stat_response_into(&mut stat_response, &stat_id);
        assert_eq!(output, [GREETING, head_response, stat_response].concat());

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 2);
        assert_eq!(snapshot.article_requests, 2);
        assert_eq!(snapshot.body_requests, 0);
    }

    #[tokio::test]
    async fn serve_session_supports_list_subcommand_requests() {
        let config = test_config();
        let (output, stats) = run_session_with_input(
            config,
            b"LIST ACTIVE\r\nLIST ACTIVE.TIMES\r\nLIST ACTIVE.TIMES comp.lang.*\r\nLIST NEWSGROUPS\r\nLIST NEWSGROUPS comp.lang.*\r\nLIST OVERVIEW.FMT\r\nLIST HEADERS\r\nLIST DISTRIB.PATS\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                LIST_RESPONSE,
                LIST_ACTIVE_TIMES_RESPONSE,
                LIST_ACTIVE_TIMES_COMP_RESPONSE,
                LIST_NEWSGROUPS_RESPONSE,
                LIST_NEWSGROUPS_COMP_RESPONSE,
                LIST_OVERVIEW_FMT_RESPONSE,
                LIST_HEADERS_RESPONSE,
                LIST_DISTRIB_PATS_RESPONSE,
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 8);
        assert_eq!(snapshot.article_requests, 0);
        assert_eq!(snapshot.body_requests, 0);
    }

    #[tokio::test]
    async fn fetch_response_rejects_invalid_message_id() {
        let mut args = test_fetch_args();
        args.message_id = Some("<bad id>".to_string());

        let err = fetch_response(&args).await.unwrap_err();
        assert!(matches!(err, ClientError::InvalidMessageId));
    }

    #[tokio::test]
    async fn fetch_response_rejects_invalid_article_selector() {
        let mut args = test_fetch_args();
        args.message_id = None;
        args.selector = Some("0".to_string());

        let err = fetch_response(&args).await.unwrap_err();
        assert!(matches!(err, ClientError::InvalidArticleSelector));
    }

    #[tokio::test]
    async fn fetch_response_clamps_pipeline_depth_for_client_engine() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = stream.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"ARTICLE <clamp@test>\r\n");

            stream
                .write_all(
                    b"220 1 <clamp@test> article follows\r\nSubject: Clamp\r\n\r\nbody\r\n.\r\n",
                )
                .await
                .unwrap();
        });

        let mut args = test_fetch_args();
        args.connect = addr;
        args.message_id = Some("clamp@test".to_string());
        args.pipeline_depth = 0;

        let response = fetch_response(&args).await.unwrap();
        assert_eq!(response.status().as_u16(), 220);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_general_request_kinds_without_message_id() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = first.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST\r\n");
            first.write_all(LIST_RESPONSE).await.unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = second.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"HELP\r\n");
            second.write_all(HELP_RESPONSE).await.unwrap();

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = third.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"CAPABILITIES\r\n");
            third
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\n.\r\n")
                .await
                .unwrap();

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fourth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"DATE\r\n");
            fourth.write_all(b"111 20260515120000\r\n").await.unwrap();

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fifth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"MODE READER\r\n");
            fifth
                .write_all(b"201 posting not permitted\r\n")
                .await
                .unwrap();

            let (mut sixth, _) = listener.accept().await.unwrap();
            sixth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = sixth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"MODE STREAM\r\n");
            sixth.write_all(b"203 streaming enabled\r\n").await.unwrap();

            let (mut seventh, _) = listener.accept().await.unwrap();
            seventh.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = seventh.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"QUIT\r\n");
            seventh.write_all(QUIT_RESPONSE).await.unwrap();
        });

        let mut list_args = test_fetch_args();
        list_args.connect = addr;
        list_args.request = Some(FetchRequestKind::List);
        list_args.message_id = None;
        let list = fetch_response(&list_args).await.unwrap();
        assert_eq!(list.kind(), RequestKind::List);
        assert_eq!(list.status().as_u16(), 215);

        let mut help_args = test_fetch_args();
        help_args.connect = addr;
        help_args.request = Some(FetchRequestKind::Help);
        help_args.message_id = None;
        let help = fetch_response(&help_args).await.unwrap();
        assert_eq!(help.kind(), RequestKind::Help);
        assert_eq!(help.status().as_u16(), 100);

        let mut capabilities_args = test_fetch_args();
        capabilities_args.connect = addr;
        capabilities_args.request = Some(FetchRequestKind::Capabilities);
        capabilities_args.message_id = None;
        let capabilities = fetch_response(&capabilities_args).await.unwrap();
        assert_eq!(capabilities.kind(), RequestKind::Capabilities);
        assert_eq!(capabilities.status().as_u16(), 101);

        let mut date_args = test_fetch_args();
        date_args.connect = addr;
        date_args.request = Some(FetchRequestKind::Date);
        date_args.message_id = None;
        let date = fetch_response(&date_args).await.unwrap();
        assert_eq!(date.kind(), RequestKind::Date);
        assert_eq!(date.status().as_u16(), 111);

        let mut mode_reader_args = test_fetch_args();
        mode_reader_args.connect = addr;
        mode_reader_args.request = Some(FetchRequestKind::ModeReader);
        mode_reader_args.message_id = None;
        let mode_reader = fetch_response(&mode_reader_args).await.unwrap();
        assert_eq!(mode_reader.kind(), RequestKind::ModeReader);
        assert_eq!(mode_reader.status().as_u16(), 201);

        let mut mode_stream_args = test_fetch_args();
        mode_stream_args.connect = addr;
        mode_stream_args.request = Some(FetchRequestKind::ModeStream);
        mode_stream_args.message_id = None;
        let mode_stream = fetch_response(&mode_stream_args).await.unwrap();
        assert_eq!(mode_stream.kind(), RequestKind::ModeStream);
        assert_eq!(mode_stream.status().as_u16(), 203);

        let mut quit_args = test_fetch_args();
        quit_args.connect = addr;
        quit_args.request = Some(FetchRequestKind::Quit);
        quit_args.message_id = None;
        let quit = fetch_response(&quit_args).await.unwrap();
        assert_eq!(quit.kind(), RequestKind::Quit);
        assert_eq!(quit.status().as_u16(), 205);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn rfc3977_compliance_fetch_response_requires_capabilities_before_extension_commands() {
        let scenarios = vec![
            (
                "AUTHINFO USER",
                {
                    let mut args = test_fetch_args();
                    args.request = Some(FetchRequestKind::AuthinfoUser);
                    args.auth_value = Some("bench-user".to_string());
                    args.message_id = None;
                    args
                },
                b"AUTHINFO USER bench-user\r\n".as_slice(),
                b"101 Capability list:\r\nVERSION 2\r\nAUTHINFO USER\r\n.\r\n".as_slice(),
                b"381 more authentication information required\r\n".as_slice(),
            ),
            (
                "CHECK",
                {
                    let mut args = test_fetch_args();
                    args.request = Some(FetchRequestKind::Check);
                    args.message_id = Some("check@test".to_string());
                    args
                },
                b"CHECK <check@test>\r\n".as_slice(),
                b"101 Capability list:\r\nVERSION 2\r\nSTREAMING\r\n.\r\n".as_slice(),
                b"238 <check@test> send article to be transferred\r\n".as_slice(),
            ),
            (
                "TAKETHIS",
                {
                    let mut args = test_fetch_args();
                    args.request = Some(FetchRequestKind::Takethis);
                    args.message_id = Some("take@test".to_string());
                    args.article_body = Some("Subject: Take\r\n\r\n.line\r\nbody".to_string());
                    args
                },
                b"TAKETHIS <take@test>\r\nSubject: Take\r\n\r\n..line\r\nbody\r\n.\r\n".as_slice(),
                b"101 Capability list:\r\nVERSION 2\r\nSTREAMING\r\n.\r\n".as_slice(),
                b"239 <take@test> article transferred ok\r\n".as_slice(),
            ),
        ];

        let mut failures = Vec::new();

        for (name, mut args, expected_request, capabilities_response, request_response) in scenarios
        {
            let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"201 fetch ready\r\n").await.unwrap();
                assert_read_request(&mut stream, b"CAPABILITIES\r\n").await;
                stream.write_all(capabilities_response).await.unwrap();
                assert_read_request(&mut stream, expected_request).await;
                stream.write_all(request_response).await.unwrap();
            });

            args.connect = addr;
            let result = time::timeout(Duration::from_millis(250), fetch_response(&args)).await;
            let server_result = server.await;

            if result.is_ok() && server_result.is_ok() {
                continue;
            }

            failures.push(format!(
                "{name}: fetch_response did not complete the negotiated command path before the timeout"
            ));
        }

        assert!(
            failures.is_empty(),
            "RFC 3977 capability negotiation is still missing for fetch-response extension commands:\n{}",
            failures.join("\n")
        );
    }

    #[tokio::test]
    async fn fetch_response_supports_list_subcommand_request_kinds() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = first.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST ACTIVE\r\n");
            first.write_all(LIST_RESPONSE).await.unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = second.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST ACTIVE.TIMES\r\n");
            second.write_all(LIST_ACTIVE_TIMES_RESPONSE).await.unwrap();

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = third.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST ACTIVE.TIMES comp.lang.*\r\n");
            third.write_all(LIST_ACTIVE_TIMES_RESPONSE).await.unwrap();

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fourth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST NEWSGROUPS\r\n");
            fourth.write_all(LIST_NEWSGROUPS_RESPONSE).await.unwrap();

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fifth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST NEWSGROUPS comp.lang.*\r\n");
            fifth.write_all(LIST_NEWSGROUPS_RESPONSE).await.unwrap();

            let (mut sixth, _) = listener.accept().await.unwrap();
            sixth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = sixth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST OVERVIEW.FMT\r\n");
            sixth.write_all(LIST_OVERVIEW_FMT_RESPONSE).await.unwrap();

            let (mut seventh, _) = listener.accept().await.unwrap();
            seventh.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = seventh.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST HEADERS\r\n");
            seventh.write_all(LIST_HEADERS_RESPONSE).await.unwrap();

            let (mut eighth, _) = listener.accept().await.unwrap();
            eighth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = eighth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LIST DISTRIB.PATS\r\n");
            eighth.write_all(LIST_DISTRIB_PATS_RESPONSE).await.unwrap();
        });

        let mut list_active_args = test_fetch_args();
        list_active_args.connect = addr;
        list_active_args.request = Some(FetchRequestKind::ListActive);
        list_active_args.message_id = None;
        let list_active = fetch_response(&list_active_args).await.unwrap();
        assert_eq!(list_active.kind(), RequestKind::ListActive);
        assert_eq!(list_active.status().as_u16(), 215);

        let mut list_active_times_args = test_fetch_args();
        list_active_times_args.connect = addr;
        list_active_times_args.request = Some(FetchRequestKind::ListActiveTimes);
        list_active_times_args.message_id = None;
        let list_active_times = fetch_response(&list_active_times_args).await.unwrap();
        assert_eq!(list_active_times.kind(), RequestKind::ListActiveTimes);
        assert_eq!(list_active_times.status().as_u16(), 215);

        let mut list_active_times_wildmat_args = test_fetch_args();
        list_active_times_wildmat_args.connect = addr;
        list_active_times_wildmat_args.request = Some(FetchRequestKind::ListActiveTimes);
        list_active_times_wildmat_args.message_id = None;
        list_active_times_wildmat_args.wildmat = Some("comp.lang.*".to_string());
        let list_active_times_wildmat = fetch_response(&list_active_times_wildmat_args)
            .await
            .unwrap();
        assert_eq!(
            list_active_times_wildmat.kind(),
            RequestKind::ListActiveTimes
        );
        assert_eq!(list_active_times_wildmat.status().as_u16(), 215);

        let mut list_newsgroups_args = test_fetch_args();
        list_newsgroups_args.connect = addr;
        list_newsgroups_args.request = Some(FetchRequestKind::ListNewsgroups);
        list_newsgroups_args.message_id = None;
        let list_newsgroups = fetch_response(&list_newsgroups_args).await.unwrap();
        assert_eq!(list_newsgroups.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups.status().as_u16(), 215);

        let mut list_newsgroups_wildmat_args = test_fetch_args();
        list_newsgroups_wildmat_args.connect = addr;
        list_newsgroups_wildmat_args.request = Some(FetchRequestKind::ListNewsgroups);
        list_newsgroups_wildmat_args.message_id = None;
        list_newsgroups_wildmat_args.wildmat = Some("comp.lang.*".to_string());
        let list_newsgroups_wildmat = fetch_response(&list_newsgroups_wildmat_args).await.unwrap();
        assert_eq!(list_newsgroups_wildmat.kind(), RequestKind::ListNewsgroups);
        assert_eq!(list_newsgroups_wildmat.status().as_u16(), 215);

        let mut list_overview_fmt_args = test_fetch_args();
        list_overview_fmt_args.connect = addr;
        list_overview_fmt_args.request = Some(FetchRequestKind::ListOverviewFmt);
        list_overview_fmt_args.message_id = None;
        let list_overview_fmt = fetch_response(&list_overview_fmt_args).await.unwrap();
        assert_eq!(list_overview_fmt.kind(), RequestKind::ListOverviewFmt);
        assert_eq!(list_overview_fmt.status().as_u16(), 215);

        let mut list_headers_args = test_fetch_args();
        list_headers_args.connect = addr;
        list_headers_args.request = Some(FetchRequestKind::ListHeaders);
        list_headers_args.message_id = None;
        let list_headers = fetch_response(&list_headers_args).await.unwrap();
        assert_eq!(list_headers.kind(), RequestKind::ListHeaders);
        assert_eq!(list_headers.status().as_u16(), 215);

        let mut list_distrib_pats_args = test_fetch_args();
        list_distrib_pats_args.connect = addr;
        list_distrib_pats_args.request = Some(FetchRequestKind::ListDistribPats);
        list_distrib_pats_args.message_id = None;
        let list_distrib_pats = fetch_response(&list_distrib_pats_args).await.unwrap();
        assert_eq!(list_distrib_pats.kind(), RequestKind::ListDistribPats);
        assert_eq!(list_distrib_pats.status().as_u16(), 215);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_header_query_request_kinds() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut first, b"HDR Subject 1-10\r\n", HDR_RESPONSE).await;

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut second,
                b"HDR Message-ID <headers@test>\r\n",
                HDR_RESPONSE,
            )
            .await;

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut third, b"XHDR Subject 1-10\r\n", XHDR_RESPONSE).await;

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut fourth,
                b"XHDR Message-ID <headers@test>\r\n",
                XHDR_RESPONSE,
            )
            .await;

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut fifth, b"HDR :bytes 1\r\n", HDR_RESPONSE).await;

            let (mut sixth, _) = listener.accept().await.unwrap();
            sixth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut sixth, b"HDR Subject\r\n", HDR_RESPONSE).await;

            let (mut seventh, _) = listener.accept().await.unwrap();
            seventh.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut seventh, b"XHDR Message-ID\r\n", XHDR_RESPONSE).await;
        });

        let mut hdr_range_args = test_fetch_args();
        hdr_range_args.connect = addr;
        hdr_range_args.request = Some(FetchRequestKind::Hdr);
        hdr_range_args.message_id = None;
        hdr_range_args.header = Some("Subject".to_string());
        hdr_range_args.selector = Some("1-10".to_string());
        let hdr_range = fetch_response(&hdr_range_args).await.unwrap();
        assert_eq!(hdr_range.kind(), RequestKind::Hdr);
        assert_eq!(hdr_range.status().as_u16(), 225);

        let mut hdr_message_id_args = test_fetch_args();
        hdr_message_id_args.connect = addr;
        hdr_message_id_args.request = Some(FetchRequestKind::Hdr);
        hdr_message_id_args.message_id = None;
        hdr_message_id_args.header = Some("Message-ID".to_string());
        hdr_message_id_args.selector = Some("<headers@test>".to_string());
        let hdr_message_id = fetch_response(&hdr_message_id_args).await.unwrap();
        assert_eq!(hdr_message_id.kind(), RequestKind::Hdr);
        assert_eq!(hdr_message_id.status().as_u16(), 225);

        let mut xhdr_range_args = test_fetch_args();
        xhdr_range_args.connect = addr;
        xhdr_range_args.request = Some(FetchRequestKind::Xhdr);
        xhdr_range_args.message_id = None;
        xhdr_range_args.header = Some("Subject".to_string());
        xhdr_range_args.selector = Some("1-10".to_string());
        let xhdr_range = fetch_response(&xhdr_range_args).await.unwrap();
        assert_eq!(xhdr_range.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_range.status().as_u16(), 221);

        let mut xhdr_message_id_args = test_fetch_args();
        xhdr_message_id_args.connect = addr;
        xhdr_message_id_args.request = Some(FetchRequestKind::Xhdr);
        xhdr_message_id_args.message_id = None;
        xhdr_message_id_args.header = Some("Message-ID".to_string());
        xhdr_message_id_args.selector = Some("<headers@test>".to_string());
        let xhdr_message_id = fetch_response(&xhdr_message_id_args).await.unwrap();
        assert_eq!(xhdr_message_id.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_message_id.status().as_u16(), 221);

        let mut hdr_metadata_args = test_fetch_args();
        hdr_metadata_args.connect = addr;
        hdr_metadata_args.request = Some(FetchRequestKind::Hdr);
        hdr_metadata_args.message_id = None;
        hdr_metadata_args.header = Some(":bytes".to_string());
        hdr_metadata_args.selector = Some("1".to_string());
        let hdr_metadata = fetch_response(&hdr_metadata_args).await.unwrap();
        assert_eq!(hdr_metadata.kind(), RequestKind::Hdr);
        assert_eq!(hdr_metadata.status().as_u16(), 225);

        let mut hdr_current_args = test_fetch_args();
        hdr_current_args.connect = addr;
        hdr_current_args.request = Some(FetchRequestKind::Hdr);
        hdr_current_args.message_id = None;
        hdr_current_args.header = Some("Subject".to_string());
        hdr_current_args.selector = None;
        let hdr_current = fetch_response(&hdr_current_args).await.unwrap();
        assert_eq!(hdr_current.kind(), RequestKind::Hdr);
        assert_eq!(hdr_current.status().as_u16(), 225);

        let mut xhdr_current_args = test_fetch_args();
        xhdr_current_args.connect = addr;
        xhdr_current_args.request = Some(FetchRequestKind::Xhdr);
        xhdr_current_args.message_id = None;
        xhdr_current_args.header = Some("Message-ID".to_string());
        xhdr_current_args.selector = None;
        let xhdr_current = fetch_response(&xhdr_current_args).await.unwrap();
        assert_eq!(xhdr_current.kind(), RequestKind::Xhdr);
        assert_eq!(xhdr_current.status().as_u16(), 221);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_overview_request_kinds() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut first, b"OVER 1-10\r\n", OVER_RESPONSE).await;

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut second, b"OVER <overview@test>\r\n", OVER_RESPONSE)
                .await;

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut third, b"XOVER 1-10\r\n", XOVER_RESPONSE).await;

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut fourth, b"OVER\r\n", OVER_RESPONSE).await;

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut fifth, b"XOVER\r\n", XOVER_RESPONSE).await;
        });

        let mut over_range_args = test_fetch_args();
        over_range_args.connect = addr;
        over_range_args.request = Some(FetchRequestKind::Over);
        over_range_args.message_id = None;
        over_range_args.selector = Some("1-10".to_string());
        let over_range = fetch_response(&over_range_args).await.unwrap();
        assert_eq!(over_range.kind(), RequestKind::Over);
        assert_eq!(over_range.status().as_u16(), 224);

        let mut over_message_id_args = test_fetch_args();
        over_message_id_args.connect = addr;
        over_message_id_args.request = Some(FetchRequestKind::Over);
        over_message_id_args.message_id = None;
        over_message_id_args.selector = Some("<overview@test>".to_string());
        let over_message_id = fetch_response(&over_message_id_args).await.unwrap();
        assert_eq!(over_message_id.kind(), RequestKind::Over);
        assert_eq!(over_message_id.status().as_u16(), 224);

        let mut xover_range_args = test_fetch_args();
        xover_range_args.connect = addr;
        xover_range_args.request = Some(FetchRequestKind::Xover);
        xover_range_args.message_id = None;
        xover_range_args.selector = Some("1-10".to_string());
        let xover_range = fetch_response(&xover_range_args).await.unwrap();
        assert_eq!(xover_range.kind(), RequestKind::Xover);
        assert_eq!(xover_range.status().as_u16(), 224);

        let mut over_current_args = test_fetch_args();
        over_current_args.connect = addr;
        over_current_args.request = Some(FetchRequestKind::Over);
        over_current_args.message_id = None;
        over_current_args.selector = None;
        let over_current = fetch_response(&over_current_args).await.unwrap();
        assert_eq!(over_current.kind(), RequestKind::Over);
        assert_eq!(over_current.status().as_u16(), 224);

        let mut xover_current_args = test_fetch_args();
        xover_current_args.connect = addr;
        xover_current_args.request = Some(FetchRequestKind::Xover);
        xover_current_args.message_id = None;
        xover_current_args.selector = None;
        let xover_current = fetch_response(&xover_current_args).await.unwrap();
        assert_eq!(xover_current.kind(), RequestKind::Xover);
        assert_eq!(xover_current.status().as_u16(), 224);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_group_navigation_and_discovery_request_kinds() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = first.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"GROUP alt.test\r\n");
            first.write_all(GROUP_RESPONSE).await.unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = second.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LISTGROUP\r\n");
            second.write_all(LISTGROUP_RESPONSE).await.unwrap();

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = third.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LISTGROUP comp.lang.rust 1-\r\n");
            third.write_all(LISTGROUP_RESPONSE).await.unwrap();

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fourth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LISTGROUP alt.test 1-10\r\n");
            fourth.write_all(LISTGROUP_RESPONSE).await.unwrap();

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = fifth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"LAST\r\n");
            fifth.write_all(LAST_RESPONSE).await.unwrap();

            let (mut sixth, _) = listener.accept().await.unwrap();
            sixth.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = sixth.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"NEXT\r\n");
            sixth.write_all(NEXT_RESPONSE).await.unwrap();

            let (mut seventh, _) = listener.accept().await.unwrap();
            seventh.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut seventh,
                b"NEWGROUPS 20260101 000000 GMT\r\n",
                NEWGROUPS_RESPONSE,
            )
            .await;

            let (mut eighth, _) = listener.accept().await.unwrap();
            eighth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut eighth,
                b"NEWNEWS comp.lang.*,alt.test 20260101 000000\r\n",
                NEWNEWS_RESPONSE,
            )
            .await;
        });

        let mut group_args = test_fetch_args();
        group_args.connect = addr;
        group_args.request = Some(FetchRequestKind::Group);
        group_args.message_id = None;
        group_args.group = Some("alt.test".to_string());
        let group = fetch_response(&group_args).await.unwrap();
        assert_eq!(group.kind(), RequestKind::Group);
        assert_eq!(group.status().as_u16(), 211);

        let mut listgroup_args = test_fetch_args();
        listgroup_args.connect = addr;
        listgroup_args.request = Some(FetchRequestKind::Listgroup);
        listgroup_args.message_id = None;
        listgroup_args.group = None;
        let listgroup = fetch_response(&listgroup_args).await.unwrap();
        assert_eq!(listgroup.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup.status().as_u16(), 211);

        let mut listgroup_range_args = test_fetch_args();
        listgroup_range_args.connect = addr;
        listgroup_range_args.request = Some(FetchRequestKind::Listgroup);
        listgroup_range_args.message_id = None;
        listgroup_range_args.group = Some("comp.lang.rust".to_string());
        listgroup_range_args.selector = Some("1-".to_string());
        let listgroup_range = fetch_response(&listgroup_range_args).await.unwrap();
        assert_eq!(listgroup_range.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_range.status().as_u16(), 211);

        let mut listgroup_group_args = test_fetch_args();
        listgroup_group_args.connect = addr;
        listgroup_group_args.request = Some(FetchRequestKind::Listgroup);
        listgroup_group_args.message_id = None;
        listgroup_group_args.group = Some("alt.test".to_string());
        listgroup_group_args.selector = Some("1-10".to_string());
        let listgroup_group = fetch_response(&listgroup_group_args).await.unwrap();
        assert_eq!(listgroup_group.kind(), RequestKind::ListGroup);
        assert_eq!(listgroup_group.status().as_u16(), 211);

        let mut last_args = test_fetch_args();
        last_args.connect = addr;
        last_args.request = Some(FetchRequestKind::Last);
        last_args.message_id = None;
        let last = fetch_response(&last_args).await.unwrap();
        assert_eq!(last.kind(), RequestKind::Last);
        assert_eq!(last.status().as_u16(), 223);

        let mut next_args = test_fetch_args();
        next_args.connect = addr;
        next_args.request = Some(FetchRequestKind::Next);
        next_args.message_id = None;
        let next = fetch_response(&next_args).await.unwrap();
        assert_eq!(next.kind(), RequestKind::Next);
        assert_eq!(next.status().as_u16(), 223);

        let mut newgroups_args = test_fetch_args();
        newgroups_args.connect = addr;
        newgroups_args.request = Some(FetchRequestKind::Newgroups);
        newgroups_args.message_id = None;
        newgroups_args.date = Some("20260101".to_string());
        newgroups_args.time = Some("000000".to_string());
        let newgroups = fetch_response(&newgroups_args).await.unwrap();
        assert_eq!(newgroups.kind(), RequestKind::NewGroups);
        assert_eq!(newgroups.status().as_u16(), 231);

        let mut newnews_args = test_fetch_args();
        newnews_args.connect = addr;
        newnews_args.request = Some(FetchRequestKind::Newnews);
        newnews_args.message_id = None;
        newnews_args.wildmat = Some("comp.lang.*,alt.test".to_string());
        newnews_args.date = Some("20260101".to_string());
        newnews_args.time = Some("000000".to_string());
        newnews_args.gmt = false;
        let newnews = fetch_response(&newnews_args).await.unwrap();
        assert_eq!(newnews.kind(), RequestKind::NewNews);
        assert_eq!(newnews.status().as_u16(), 230);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_supports_remaining_rfc_request_kinds() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        async fn expect_negotiated_request(
            stream: &mut TcpStream,
            expected_request: &[u8],
            response: &[u8],
        ) {
            assert_read_request(stream, b"CAPABILITIES\r\n").await;
            stream
                .write_all(b"101 Capability list:\r\nVERSION 2\r\nREADER\r\nSTARTTLS\r\n.\r\n")
                .await
                .unwrap();
            assert_read_request(stream, expected_request).await;
            stream.write_all(response).await.unwrap();
        }

        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut first, b"POST\r\n", POST_RESPONSE).await;

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut second, b"IHAVE <ihave@test>\r\n", IHAVE_RESPONSE).await;

            let (mut third, _) = listener.accept().await.unwrap();
            third.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut third, b"CHECK <check@test>\r\n", CHECK_RESPONSE).await;

            let (mut fourth, _) = listener.accept().await.unwrap();
            fourth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut fourth,
                b"TAKETHIS <take@test>\r\nSubject: Taken\r\n\r\n..dot line\r\npayload\r\n.\r\n",
                TAKETHIS_RESPONSE,
            )
            .await;

            let (mut fifth, _) = listener.accept().await.unwrap();
            fifth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut fifth,
                b"AUTHINFO USER bench-user\r\n",
                AUTHINFO_RESPONSE,
            )
            .await;

            let (mut sixth, _) = listener.accept().await.unwrap();
            sixth.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(
                &mut sixth,
                b"AUTHINFO PASS bench-pass\r\n",
                AUTHINFO_RESPONSE,
            )
            .await;

            let (mut seventh, _) = listener.accept().await.unwrap();
            seventh.write_all(b"201 fetch ready\r\n").await.unwrap();
            expect_negotiated_request(&mut seventh, b"STARTTLS\r\n", STARTTLS_RESPONSE).await;
        });

        let mut post_args = test_fetch_args();
        post_args.connect = addr;
        post_args.request = Some(FetchRequestKind::Post);
        post_args.message_id = None;
        let post = fetch_response(&post_args).await.unwrap();
        assert_eq!(post.kind(), RequestKind::Post);
        assert_eq!(post.status().as_u16(), 340);

        let mut ihave_args = test_fetch_args();
        ihave_args.connect = addr;
        ihave_args.request = Some(FetchRequestKind::Ihave);
        ihave_args.message_id = Some("ihave@test".to_string());
        let ihave = fetch_response(&ihave_args).await.unwrap();
        assert_eq!(ihave.kind(), RequestKind::Ihave);
        assert_eq!(ihave.status().as_u16(), 335);

        let mut check_args = test_fetch_args();
        check_args.connect = addr;
        check_args.request = Some(FetchRequestKind::Check);
        check_args.message_id = Some("check@test".to_string());
        let check = fetch_response(&check_args).await.unwrap();
        assert_eq!(check.kind(), RequestKind::Check);
        assert_eq!(check.status().as_u16(), 238);

        let mut takethis_args = test_fetch_args();
        takethis_args.connect = addr;
        takethis_args.request = Some(FetchRequestKind::Takethis);
        takethis_args.message_id = Some("take@test".to_string());
        takethis_args.article_body = Some("Subject: Taken\r\n\r\n.dot line\r\npayload".to_string());
        let takethis = fetch_response(&takethis_args).await.unwrap();
        assert_eq!(takethis.kind(), RequestKind::TakeThis);
        assert_eq!(takethis.status().as_u16(), 239);

        let mut auth_user_args = test_fetch_args();
        auth_user_args.connect = addr;
        auth_user_args.request = Some(FetchRequestKind::AuthinfoUser);
        auth_user_args.message_id = None;
        auth_user_args.auth_value = Some("bench-user".to_string());
        let auth_user = fetch_response(&auth_user_args).await.unwrap();
        assert_eq!(auth_user.kind(), RequestKind::AuthInfoUser);
        assert_eq!(auth_user.status().as_u16(), 281);

        let mut auth_pass_args = test_fetch_args();
        auth_pass_args.connect = addr;
        auth_pass_args.request = Some(FetchRequestKind::AuthinfoPass);
        auth_pass_args.message_id = None;
        auth_pass_args.auth_value = Some("bench-pass".to_string());
        let auth_pass = fetch_response(&auth_pass_args).await.unwrap();
        assert_eq!(auth_pass.kind(), RequestKind::AuthInfoPass);
        assert_eq!(auth_pass.status().as_u16(), 281);

        let mut starttls_args = test_fetch_args();
        starttls_args.connect = addr;
        starttls_args.request = Some(FetchRequestKind::Starttls);
        starttls_args.message_id = None;
        let starttls = fetch_response(&starttls_args).await.unwrap();
        assert_eq!(starttls.kind(), RequestKind::StartTls);
        assert_eq!(starttls.status().as_u16(), 382);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_rejects_missing_message_id_for_message_id_only_requests() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Ihave);
        args.message_id = None;
        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::MissingMessageId
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_range_selector_for_article_style_requests() {
        let mut args = test_fetch_args();
        args.message_id = None;
        args.selector = Some("1-10".to_string());

        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::InvalidArticleSelector
        ));
    }

    #[tokio::test]
    async fn fetch_response_supports_article_request_current_and_numeric_selector() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            first.write_all(b"201 fetch ready\r\n").await.unwrap();

            let mut request = [0_u8; 128];
            let read = first.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"ARTICLE\r\n");
            first
                .write_all(
                    b"220 1 <article.1@nntpbench.local> article follows\r\nSubject: Current\r\n\r\nbody\r\n.\r\n",
                )
                .await
                .unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            second.write_all(b"201 fetch ready\r\n").await.unwrap();
            let read = second.read(&mut request).await.unwrap();
            assert_eq!(&request[..read], b"BODY 42\r\n");
            second
                .write_all(b"222 42 <article.42@nntpbench.local> body follows\r\nbody\r\n.\r\n")
                .await
                .unwrap();
        });

        let mut current_args = test_fetch_args();
        current_args.connect = addr;
        current_args.message_id = None;
        current_args.selector = None;
        let current = fetch_response(&current_args).await.unwrap();
        assert_eq!(current.kind(), RequestKind::Article);
        assert_eq!(current.status().as_u16(), 220);

        let mut numeric_args = test_fetch_args();
        numeric_args.connect = addr;
        numeric_args.request = Some(FetchRequestKind::Body);
        numeric_args.message_id = None;
        numeric_args.selector = Some("42".to_string());
        let numeric = fetch_response(&numeric_args).await.unwrap();
        assert_eq!(numeric.kind(), RequestKind::Body);
        assert_eq!(numeric.status().as_u16(), 222);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_response_rejects_missing_header_query_arguments() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Hdr);
        args.message_id = None;
        args.header = None;
        args.selector = Some("1-10".to_string());
        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::MissingHeaderName
        ));

        args.header = Some("Bad Header".to_string());
        args.selector = None;
        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::InvalidHeaderName
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_invalid_xover_selector() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Xover);
        args.message_id = None;
        args.selector = Some("<message-id-is-not-a-legacy-xover-range>".to_string());

        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::InvalidArticleSelector
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_missing_group_argument() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Group);
        args.message_id = None;
        args.group = None;

        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::MissingGroupName
        ));

        args.request = Some(FetchRequestKind::Listgroup);
        args.selector = Some("1-".to_string());
        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::MissingGroupName
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_invalid_listgroup_range() {
        let mut args = test_fetch_args();
        args.request = Some(FetchRequestKind::Listgroup);
        args.message_id = None;
        args.group = Some("alt.test".to_string());
        args.selector = Some("-10".to_string());

        assert!(matches!(
            fetch_response(&args).await.unwrap_err(),
            ClientError::InvalidListGroupRange
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_missing_discovery_arguments() {
        let mut newgroups_args = test_fetch_args();
        newgroups_args.request = Some(FetchRequestKind::Newgroups);
        newgroups_args.message_id = None;
        newgroups_args.date = None;
        newgroups_args.time = Some("000000".to_string());
        assert!(matches!(
            fetch_response(&newgroups_args).await.unwrap_err(),
            ClientError::MissingDate
        ));

        newgroups_args.date = Some("20260101".to_string());
        newgroups_args.time = None;
        assert!(matches!(
            fetch_response(&newgroups_args).await.unwrap_err(),
            ClientError::MissingTime
        ));

        let mut newnews_args = test_fetch_args();
        newnews_args.request = Some(FetchRequestKind::Newnews);
        newnews_args.message_id = None;
        newnews_args.wildmat = None;
        newnews_args.date = Some("20260101".to_string());
        newnews_args.time = Some("000000".to_string());
        assert!(matches!(
            fetch_response(&newnews_args).await.unwrap_err(),
            ClientError::MissingWildmat
        ));
    }

    #[tokio::test]
    async fn fetch_response_rejects_missing_remaining_rfc_arguments() {
        let mut takethis_args = test_fetch_args();
        takethis_args.request = Some(FetchRequestKind::Takethis);
        takethis_args.article_body = None;
        assert!(matches!(
            fetch_response(&takethis_args).await.unwrap_err(),
            ClientError::MissingArticleBody
        ));

        let mut auth_args = test_fetch_args();
        auth_args.request = Some(FetchRequestKind::AuthinfoUser);
        auth_args.message_id = None;
        auth_args.auth_value = None;
        assert!(matches!(
            fetch_response(&auth_args).await.unwrap_err(),
            ClientError::MissingAuthInfoValue
        ));

        auth_args.auth_value = Some("bad\nvalue".to_string());
        assert!(matches!(
            fetch_response(&auth_args).await.unwrap_err(),
            ClientError::InvalidAuthInfoValue
        ));
    }

    #[tokio::test]
    async fn reads_pipelined_commands_in_fifo_order() {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"ARTICLE <a@test>\r\nBODY <b@test>\r\nDATE\r\nMODE READER\r\nQUIT\r\n")
            .await
            .unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![
                RequestKind::Article,
                RequestKind::Body,
                RequestKind::Date,
                RequestKind::ModeReader,
                RequestKind::Quit
            ]
        );
    }

    #[tokio::test]
    async fn read_command_batch_preserves_full_length_message_id_without_allocating_per_command() {
        // RFC 3977 sections 3.1 and 9.8 cap command lines at 512 octets
        // including CRLF and message-ids at 250 octets.
        let long_message = format!("<{}@example.test>", "a".repeat(235));
        let wire = format!("ARTICLE {long_message}\r\n");
        assert!(wire.len() <= MAX_COMMAND_LINE_BYTES);

        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(wire.as_bytes()).await.unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_message_id(&command_batch[0], &command_lines)
                .unwrap()
                .as_str(),
            long_message
        );
    }

    #[tokio::test]
    async fn read_command_batch_returns_false_on_clean_eof() {
        let (client, server) = tokio::io::duplex(1024);
        drop(client);
        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            !read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert!(command_batch.is_empty());
    }

    #[tokio::test]
    async fn read_command_batch_stops_at_partial_buffered_command() {
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(b"ARTICLE 1\r\nBODY 2").await.unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::Article]
        );
    }

    #[tokio::test]
    async fn read_command_batch_respects_max_pipeline_depth() {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"ARTICLE 1\r\nBODY 2\r\nQUIT\r\n")
            .await
            .unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                2
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::Article, RequestKind::Body]
        );
    }

    #[tokio::test]
    async fn read_command_batch_clears_reused_batch_between_reads() {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"ARTICLE 1\r\nBODY 2\r\nQUIT\r\n")
            .await
            .unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                2
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::Article, RequestKind::Body]
        );

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                2
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::Quit]
        );
    }

    #[tokio::test]
    async fn read_command_batch_consumes_takethis_payload_as_one_command() {
        // RFC 3977 section 3.1.1 uses "." CRLF as the multiline block terminator.
        // A complete TAKETHIS command body must be consumed as part of the TAKETHIS command
        // so the following command is parsed only after the terminating dot line:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nQUIT\r\n")
            .await
            .unwrap();

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::TakeThis, RequestKind::Quit]
        );
    }

    #[tokio::test]
    async fn read_command_batch_accepts_long_takethis_body_lines() {
        // RFC 3977 section 3.1 limits command lines, but section 3.1.1
        // multiline data blocks are terminated by "." CRLF rather than a
        // 512-octet command-line bound.
        let (mut client, server) = tokio::io::duplex(2048);
        let mut wire = b"TAKETHIS <take@test>\r\nHeader: value\r\n".to_vec();
        wire.extend(std::iter::repeat_n(
            b'x',
            protocol::MAX_INITIAL_RESPONSE_LINE_BYTES + 128,
        ));
        wire.extend_from_slice(b"\r\n.\r\nQUIT\r\n");
        client.write_all(&wire).await.unwrap();

        let mut reader = BufReader::with_capacity(128, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        assert!(
            read_command_batch(
                &mut reader,
                &mut command_buf,
                Some(&mut command_lines),
                &mut command_batch,
                8
            )
            .await
            .unwrap()
        );
        assert_eq!(
            command_batch
                .iter()
                .map(|command| command.kind)
                .collect::<Vec<_>>(),
            vec![RequestKind::TakeThis, RequestKind::Quit]
        );
    }

    #[tokio::test]
    async fn read_command_batch_rejects_lf_only_takethis_terminator() {
        // RFC 3977 section 3.1.1 requires the TAKETHIS data block terminator to be
        // "." CRLF. A bare-LF "." line must not end the body or expose the next command:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\n.\nQUIT\r\n")
            .await
            .unwrap();
        drop(client);

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        let err = read_command_batch(
            &mut reader,
            &mut command_buf,
            Some(&mut command_lines),
            &mut command_batch,
            8,
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(command_batch.is_empty());
    }

    #[tokio::test]
    async fn rfc3977_compliance_read_command_batch_rejects_unstuffed_dot_takethis_body_line() {
        // RFC 3977 section 3.1.1 requires a data line beginning with "." in a
        // command-continuation body to be dot-stuffed. A single-dot-prefixed
        // content line is invalid, while "." CRLF alone is the terminator:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\n.body\r\n.\r\nQUIT\r\n")
            .await
            .unwrap();
        drop(client);

        let mut reader = BufReader::with_capacity(1024, server);
        let mut command_buf = [0; MAX_COMMAND_LINE_BYTES];
        let mut command_lines = CommandLineBatch::default();
        let mut command_batch = CommandBatch::new();

        let err = read_command_batch(
            &mut reader,
            &mut command_buf,
            Some(&mut command_lines),
            &mut command_batch,
            8,
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(command_batch.is_empty());
    }

    #[tokio::test]
    async fn serve_session_returns_pipelined_responses_in_order_and_counts_stats() {
        let (output, stats) = run_session_with_input(
            test_config(),
            b"GROUP alt.test\r\nBODY 2\r\nARTICLE 1\r\nCAPABILITIES\r\nDATE\r\nMODE READER\r\nHEAD 1\r\nQUIT\r\n",
        )
        .await;

        let text = String::from_utf8_lossy(&output);
        let group = text.find("211 3 1 3 alt.test").unwrap();
        let body = text.find("222 2").unwrap();
        let article = text.find("220 1").unwrap();
        let caps = text.find("101 Capability").unwrap();
        let date = text.find("111 ").unwrap();
        let mode = text.find("201 posting not permitted").unwrap();
        let head = text.find("221 1 <article.1@nntpbench.local>").unwrap();
        let quit = text.find("205 closing").unwrap();
        assert!(group < body);
        assert!(body < article);
        assert!(article < caps);
        assert!(caps < date);
        assert!(date < mode);
        assert!(mode < head);
        assert!(head < quit);

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 8);
        assert_eq!(snapshot.body_requests, 1);
        assert_eq!(snapshot.article_requests, 2);
        assert_eq!(snapshot.pipeline_batches, 1);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);
    }

    #[tokio::test]
    async fn serve_session_reads_article_responses_from_article_dir() {
        let article_dir = unique_temp_dir("server-articles");
        let response =
            b"220 2 <article.2@test> article follows\r\nSubject: stored\r\n\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();
        let message_response =
            b"220 1 <stored@ngPost> article follows\r\nSubject: message\r\n\r\nbody\r\n.\r\n";
        let message_id = MessageId::from_borrowed("<stored@ngPost>").unwrap();
        let message_path = message_id_tree_path(&article_dir, &message_id);
        fs::create_dir_all(message_path.parent().unwrap()).unwrap();
        fs::write(&message_path, message_response).unwrap();

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"GROUP alt.test\r\nARTICLE 2\r\nARTICLE <stored@ngPost>\r\nARTICLE 3\r\nQUIT\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                GROUP_RESPONSE,
                response,
                message_response,
                b"423 no article with that number\r\n".as_slice(),
                QUIT_RESPONSE
            ]
            .concat()
        );
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 5);
        assert_eq!(snapshot.article_requests, 3);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[tokio::test]
    async fn serve_session_reads_article_family_responses_from_article_dir() {
        let article_dir = unique_temp_dir("server-article-family");
        let response = b"220 2 <article.2@test> article follows\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n\r\n..dot line\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"GROUP alt.test\r\nARTICLE 2\r\nHEAD 2\r\nBODY 2\r\nSTAT 2\r\nQUIT\r\n",
        )
        .await;

        let expected_group = b"211 1 2 2 alt.test\r\n";
        let expected_head = b"221 2 <article.2@test> article retrieved\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
        let expected_body = b"222 2 <article.2@test> body follows\r\n..dot line\r\nbody\r\n.\r\n";
        let expected_stat = b"223 2 <article.2@test> article retrieved\r\n";
        assert_eq!(
            output,
            [
                GREETING,
                expected_group,
                response,
                expected_head,
                expected_body,
                expected_stat,
                QUIT_RESPONSE,
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 6);
        assert_eq!(snapshot.article_requests, 3);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[tokio::test]
    async fn rfc3977_compliance_article_dir_group_state_uses_indexed_articles() {
        let article_dir = unique_temp_dir("server-article-index");
        let response = b"220 2 <article.2@test> article follows\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"GROUP alt.test\r\nLISTGROUP\r\nARTICLE 1\r\nARTICLE 2\r\nLAST\r\nNEXT\r\nQUIT\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                b"211 1 2 2 alt.test\r\n".as_slice(),
                b"211 1 2 2 alt.test\r\n2\r\n.\r\n".as_slice(),
                b"423 no article with that number\r\n".as_slice(),
                response,
                b"422 no previous article in this group\r\n".as_slice(),
                b"421 no next article in this group\r\n".as_slice(),
                QUIT_RESPONSE,
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 7);
        assert_eq!(snapshot.article_requests, 2);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[test]
    fn server_config_tracks_article_index_build_errors() {
        let article_dir = write_temp_segments("article-index-error", "not a directory");

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let config = ServerConfig::from_args(args);

        assert!(
            config.article_index_error.is_some(),
            "article_dir index build errors should be visible to callers"
        );

        fs::remove_file(article_dir).unwrap();
    }

    #[tokio::test]
    async fn rfc3977_compliance_article_dir_discovery_views_track_store() {
        let article_dir = unique_temp_dir("server-article-discovery");
        let response = b"220 2 <article.2@test> article follows\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"LIST ACTIVE\r\nNEWGROUPS 20260515 000000 GMT\r\nNEWNEWS alt.* 20260515 000000 GMT\r\nQUIT\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                b"215 list of newsgroups follows\r\nalt.test 2 2 y\r\n.\r\n".as_slice(),
                b"231 list of new newsgroups follows\r\nalt.test 2 2 y\r\n.\r\n".as_slice(),
                b"230 list of new articles follows\r\n<article.2@test>\r\n.\r\n".as_slice(),
                QUIT_RESPONSE,
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 4);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[tokio::test]
    async fn rfc3977_compliance_article_dir_overview_and_header_views_track_store() {
        let article_dir = unique_temp_dir("server-article-header");
        let response = b"220 2 <article.2@test> article follows\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();

        let article = Article::parse(response).unwrap();
        let headers = article.headers.unwrap();
        let body = article.body.unwrap();
        let overview_bytes = headers.as_bytes().len() as u64 + body.len() as u64 + 2;
        let lines = memchr::memchr_iter(b'\n', &body).count() as u64;
        let subject = headers.get("Subject").unwrap();
        let from = headers.get("From").unwrap();
        let date = headers.get("Date").unwrap();
        let message_id = article.message_id.as_str();
        let references = headers.get("References").unwrap_or(&[]);

        let expected_overview_row = |row_key: &str| {
            format!(
                "224 Overview information follows\r\n{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n.\r\n",
                row_key,
                std::str::from_utf8(subject).unwrap(),
                std::str::from_utf8(from).unwrap(),
                std::str::from_utf8(date).unwrap(),
                message_id,
                std::str::from_utf8(references).unwrap_or_default(),
                overview_bytes,
                lines
            )
        };
        let expected_numeric_overview_row = expected_overview_row("2");
        let expected_message_id_overview_row = expected_overview_row("0");
        let expected_header_row = "225 headers follow\r\n2 stored\r\n.\r\n";
        let expected_xheader_row = "221 headers follow\r\n2 stored\r\n.\r\n";
        let expected_message_id_header_row = "225 headers follow\r\n0 stored\r\n.\r\n";
        let expected_message_id_xheader_row =
            "221 headers follow\r\n<article.2@test> stored\r\n.\r\n";

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"GROUP alt.test\r\nOVER 2\r\nXOVER 2\r\nHDR Subject 2\r\nXHDR Subject 2\r\nOVER <article.2@test>\r\nHDR Subject <article.2@test>\r\nXHDR Subject <article.2@test>\r\nQUIT\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                b"211 1 2 2 alt.test\r\n".as_slice(),
                expected_numeric_overview_row.as_bytes(),
                expected_numeric_overview_row.as_bytes(),
                expected_header_row.as_bytes(),
                expected_xheader_row.as_bytes(),
                expected_message_id_overview_row.as_bytes(),
                expected_message_id_header_row.as_bytes(),
                expected_message_id_xheader_row.as_bytes(),
                QUIT_RESPONSE,
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 9);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[tokio::test]
    async fn post_and_ihave_reject_on_an_open_connection_without_a_buffered_body() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, peer) = listener.accept().await.unwrap();
                serve_session(stream, peer, test_config(), Arc::new(Stats::new()))
                    .await
                    .unwrap();
            }
        });

        async fn read_crlf_line(stream: &mut TcpStream) -> Vec<u8> {
            let mut line = Vec::new();
            let mut byte = [0_u8; 1];
            loop {
                stream.read_exact(&mut byte).await.unwrap();
                line.push(byte[0]);
                if line.ends_with(b"\n") {
                    return line;
                }
            }
        }

        let mut raw = TcpStream::connect(addr).await.unwrap();
        let greeting = read_crlf_line(&mut raw).await;
        assert_eq!(greeting, GREETING);
        raw.write_all(b"POST\r\n").await.unwrap();
        let rejected = tokio::time::timeout(Duration::from_secs(2), read_crlf_line(&mut raw))
            .await
            .expect("open POST waited for a body");
        assert_eq!(rejected, b"440 posting not permitted\r\n");
        raw.write_all(b"IHAVE <one@test>\r\n").await.unwrap();
        let rejected = tokio::time::timeout(Duration::from_secs(2), read_crlf_line(&mut raw))
            .await
            .expect("open IHAVE waited for a body");
        assert_eq!(rejected, b"435 article not wanted\r\n");
        raw.write_all(b"QUIT\r\n").await.unwrap();
        let closed = read_crlf_line(&mut raw).await;
        assert_eq!(closed, QUIT_RESPONSE);
        drop(raw);

        let connection = ClientConnection::connect(addr).await.unwrap();
        let post = tokio::time::timeout(
            Duration::from_secs(2),
            connection.post_article(ArticleTransfer::from_owned(b"Subject: one\r\n\r\nbody\r\n")),
        )
        .await
        .expect("post_article waited for a body the server did not offer")
        .unwrap();
        assert_eq!(post.as_bytes(), b"440 posting not permitted\r\n");
        let ihave = tokio::time::timeout(
            Duration::from_secs(2),
            connection.ihave_article(
                MessageId::from_borrowed("<one@test>").unwrap(),
                ArticleTransfer::from_owned(b"Subject: one\r\n\r\nbody\r\n"),
            ),
        )
        .await
        .expect("ihave_article waited for a body the server did not offer")
        .unwrap();
        assert_eq!(ihave.as_bytes(), b"435 article not wanted\r\n");
        connection.quit().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_session_supports_backend_negotiation_commands() {
        let (output, stats) =
            run_session_with_input(test_config(), b"MODE READER\r\nDATE\r\nQUIT\r\n").await;

        let prefix = [GREETING, MODE_READER_RESPONSE].concat();
        assert!(output.starts_with(&prefix));
        let date_start = prefix.len();
        assert_date_response(&output[date_start..date_start + 20]);
        assert_eq!(
            &output[date_start + 20..],
            b"205 closing connection\r\n".as_slice()
        );
        assert_eq!(stats.snapshot().commands, 3);
    }

    #[tokio::test]
    async fn serve_session_supports_help_and_quit_commands() {
        let (output, stats) =
            run_session_with_input(test_config(), b"LIST\r\nHELP\r\nQUIT\r\n").await;

        assert_eq!(
            output,
            [GREETING, LIST_RESPONSE, HELP_RESPONSE, QUIT_RESPONSE].concat()
        );
        assert_eq!(stats.snapshot().commands, 3);
    }

    #[tokio::test]
    async fn serve_session_supports_overview_commands() {
        let (output, stats) = run_session_with_input(
            test_config(),
            b"GROUP alt.test\r\nOVER 1-10\r\nOVER <overview@test>\r\nXOVER 1-10\r\nXOVER <overview@test>\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                GROUP_RESPONSE,
                OVER_ALL_RESPONSE,
                OVER_MESSAGE_ID_RESPONSE,
                OVER_ALL_RESPONSE,
                b"501 command syntax error\r\n",
            ]
            .concat()
        );
        assert_eq!(stats.snapshot().commands, 5);
    }

    #[tokio::test]
    async fn serve_session_supports_group_navigation_commands() {
        let config = test_config();
        let mut article_response = Vec::with_capacity(generated_response_buffer_capacity(
            config.article_bytes,
            config.body_bytes,
        ));
        let article_response =
            build_selected_article_response_into(&mut article_response, 2, &config);
        let (output, stats) = run_session_with_input(
            config,
            b"GROUP alt.test\r\nLISTGROUP\r\nLISTGROUP alt.test\r\nLISTGROUP 1-\r\nLISTGROUP 2-3\r\nLISTGROUP alt.test 1-10\r\nARTICLE 2\r\nLAST\r\nNEXT\r\n",
        )
        .await;

        let mut expected = Vec::new();
        expected.extend_from_slice(GREETING);
        expected.extend_from_slice(GROUP_RESPONSE);
        expected.extend_from_slice(LISTGROUP_RESPONSE);
        expected.extend_from_slice(LISTGROUP_RESPONSE);
        expected.extend_from_slice(b"411 no such newsgroup\r\n");
        expected.extend_from_slice(b"411 no such newsgroup\r\n");
        expected.extend_from_slice(LISTGROUP_RESPONSE);
        expected.extend_from_slice(article_response);
        expected.extend_from_slice(LAST_RESPONSE);
        expected.extend_from_slice(NEXT_RESPONSE);
        assert_eq!(output, expected);
        assert_eq!(stats.snapshot().commands, 9);
    }

    #[tokio::test]
    async fn serve_session_supports_discovery_commands() {
        let (output, stats) = run_session_with_input(
            test_config(),
            b"NEWGROUPS 20260101 000000 GMT\r\nNEWNEWS alt.* 20260101 000000\r\n",
        )
        .await;

        assert_eq!(
            output,
            [GREETING, NEWGROUPS_RESPONSE, NEWNEWS_RESPONSE].concat()
        );
        assert_eq!(stats.snapshot().commands, 2);
    }

    #[tokio::test]
    async fn serve_session_supports_remaining_rfc_commands() {
        let (output, stats) = run_session_with_input(
            test_config(),
            b"POST\r\nIHAVE <ihave@test>\r\nCHECK <check@test>\r\nTAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nAUTHINFO USER bench\r\nAUTHINFO PASS bench\r\nSTARTTLS\r\n",
        )
        .await;

        assert_eq!(
            output,
            [
                GREETING,
                b"440 posting not permitted\r\n".as_slice(),
                b"435 article not wanted\r\n",
                b"502 command unavailable\r\n",
                b"502 command unavailable\r\n",
                b"483 command unavailable until TLS has been negotiated\r\n",
                b"483 command unavailable until TLS has been negotiated\r\n",
                b"502 command unavailable\r\n",
            ]
            .concat()
        );
        assert_eq!(stats.snapshot().commands, 7);
    }

    #[tokio::test]
    async fn serve_session_handles_large_response_after_pending_small_response() {
        let mut args = test_args();
        args.body_bytes = 8192;
        args.article_bytes = 8192;
        args.flush = true;
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"CAPABILITIES\r\nBODY <large-body@test>\r\n",
        )
        .await;

        let text = String::from_utf8_lossy(&output);
        assert!(text.find("101 Capability").unwrap() < text.find("222 0").unwrap());
        assert!(output.ends_with(b"\r\n.\r\n"));
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 2);
        assert_eq!(snapshot.body_requests, 1);
    }

    #[tokio::test]
    async fn serve_session_flushes_small_response_when_client_closes() {
        let (output, stats) = run_session_with_input(test_config(), b"CAPABILITIES\r\n").await;
        assert!(output.starts_with(GREETING));
        assert!(output.ends_with(CAPABILITIES_RESPONSE));
        assert_eq!(stats.snapshot().commands, 1);
    }

    #[tokio::test]
    async fn serve_session_flushes_on_quit_when_configured() {
        let mut args = test_args();
        args.flush = true;
        let (output, stats) =
            run_session_with_input(Arc::new(ServerConfig::from_args(args)), b"QUIT\r\n").await;
        assert_eq!(
            output,
            [GREETING, b"205 closing connection\r\n".as_slice()].concat()
        );
        assert_eq!(stats.snapshot().commands, 1);
    }

    #[tokio::test]
    async fn serve_session_writes_large_response_with_no_pending_prefix() {
        let mut args = test_args();
        args.body_bytes = 8192;
        let (output, stats) = run_session_with_input(
            Arc::new(ServerConfig::from_args(args)),
            b"BODY <large-body@test>\r\n",
        )
        .await;
        assert!(output.starts_with(GREETING));
        assert!(output[GREETING.len()..].starts_with(b"222 0 <large-body@test>"));
        assert!(output.ends_with(b"\r\n.\r\n"));
        assert_eq!(stats.snapshot().body_requests, 1);
    }

    #[tokio::test]
    async fn serve_session_exits_after_greeting_when_client_closes() {
        let (output, stats) = run_session_with_input(test_config(), b"").await;
        assert_eq!(output, GREETING);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 0);
        assert_eq!(snapshot.bytes_sent, GREETING.len() as u64);
    }

    #[tokio::test]
    async fn serve_session_reports_greeting_write_error() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());
        let server = tokio::spawn({
            let stats = stats.clone();
            async move {
                let (stream, peer_addr) = listener.accept().await.unwrap();
                let mut args = test_args();
                args.article_bytes = 8192;
                serve_session(
                    stream,
                    peer_addr,
                    Arc::new(ServerConfig::from_args(args)),
                    stats,
                )
                .await
            }
        });

        let client = TcpStream::connect(addr).await.unwrap();
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);

        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn serve_session_reports_read_error_after_greeting() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());
        let server = tokio::spawn({
            let stats = stats.clone();
            async move {
                let (stream, peer_addr) = listener.accept().await.unwrap();
                serve_session(stream, peer_addr, test_config(), stats).await
            }
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut greeting = [0_u8; GREETING.len()];
        client.read_exact(&mut greeting).await.unwrap();
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);

        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn serve_session_reports_response_write_error() {
        let listener = bind_listener("127.0.0.1:0".parse().unwrap(), 128, false).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());
        let server = tokio::spawn({
            let stats = stats.clone();
            async move {
                let (stream, peer_addr) = listener.accept().await.unwrap();
                serve_session(stream, peer_addr, test_config(), stats).await
            }
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut greeting = [0_u8; GREETING.len()];
        client.read_exact(&mut greeting).await.unwrap();
        client.write_all(b"ARTICLE 1\r\n").await.unwrap();
        socket2::SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);

        assert!(server.await.unwrap().is_err());
    }

    #[test]
    fn for_each_request_line_in_batch_returns_consumed_prefix() {
        let mut batch = Vec::with_capacity(8);
        let consumed =
            for_each_request_line_in_batch(b"ARTICLE 1\r\nBODY 2\r\nQUIT", 8, |request| {
                batch.push(request.kind());
            });

        assert_eq!(consumed, b"ARTICLE 1\r\nBODY 2\r\n".len());
        assert_eq!(batch, vec![RequestKind::Article, RequestKind::Body]);

        batch.clear();
        // RFC 3977 section 3.1 makes CRLF the only line terminator:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1
        // The batch scanner must not keep the old LF-only command behavior.
        let consumed = for_each_request_line_in_batch(b"DATE\nMODE READER\n", 8, |request| {
            batch.push(request.kind());
        });
        assert_eq!(consumed, 0);
        assert!(batch.is_empty());

        batch.clear();
        let consumed = for_each_request_line_in_batch(
            b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nQUIT\r\n",
            8,
            |request| batch.push(request.kind()),
        );
        assert_eq!(
            consumed,
            b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\n.\r\nQUIT\r\n".len()
        );
        assert_eq!(batch, vec![RequestKind::TakeThis, RequestKind::Quit]);
    }

    #[test]
    fn for_each_request_line_in_batch_discards_header_like_post_and_ihave_bodies() {
        let mut batch = Vec::with_capacity(4);
        let post = b"POST\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(post, 8, |request| {
            batch.push(request.kind());
        });
        assert_eq!(consumed, post.len());
        assert_eq!(batch, vec![RequestKind::Post, RequestKind::Quit]);

        batch.clear();
        let ihave = b"IHAVE <article@test>\r\nSubject: one\r\n\r\nbody\r\n.\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(ihave, 8, |request| {
            batch.push(request.kind());
        });
        assert_eq!(consumed, ihave.len());
        assert_eq!(batch, vec![RequestKind::Ihave, RequestKind::Quit]);

        batch.clear();
        let bare = b"POST\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(bare, 8, |request| {
            batch.push(request.kind());
        });
        assert_eq!(consumed, bare.len());
        assert_eq!(batch, vec![RequestKind::Post, RequestKind::Quit]);
    }

    #[test]
    fn for_each_request_line_in_batch_waits_for_a_complete_post_body() {
        let mut batch = Vec::with_capacity(2);
        let input = b"POST\r\nSubject: one\r\n\r\nbody\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(input, 8, |request| {
            batch.push(request.kind());
        });
        assert_eq!(consumed, 0);
        assert!(batch.is_empty());
    }

    #[test]
    fn for_each_request_line_in_batch_skips_incomplete_takethis_until_body_finishes() {
        // RFC 3977 section 3.1.1 requires a complete "." CRLF terminator before a
        // TAKETHIS body is complete. Without that dot line, the batch scanner must not
        // expose the TAKETHIS command or any following bytes as separate commands:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let mut batch = Vec::with_capacity(4);
        let input = b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(input, 8, |request| {
            batch.push(request.kind());
        });

        assert_eq!(consumed, 0);
        assert!(batch.is_empty());
    }

    #[test]
    fn for_each_request_line_in_batch_requires_crlf_dot_terminator_for_takethis() {
        // RFC 3977 section 3.1.1 names "." CRLF as the multiline terminator. The batch
        // scanner must not treat "." LF as a complete TAKETHIS body terminator even if a
        // later command line has a valid CRLF:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let mut batch = Vec::with_capacity(4);
        let input = b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\nbody\n.\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(input, 8, |request| {
            batch.push(request.kind());
        });

        assert_eq!(consumed, 0);
        assert!(batch.is_empty());
    }

    #[test]
    fn rfc3977_compliance_for_each_request_line_in_batch_rejects_unstuffed_dot_takethis_body_line()
    {
        // RFC 3977 section 3.1.1 requires dot-prefixed data lines in command
        // continuations to be dot-stuffed. The batch scanner must not expose an
        // invalid TAKETHIS body as a complete command followed by pipelined input:
        // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
        let mut batch = Vec::with_capacity(4);
        let input = b"TAKETHIS <take@test>\r\nHeader: value\r\n\r\n.body\r\n.\r\nQUIT\r\n";
        let consumed = for_each_request_line_in_batch(input, 8, |request| {
            batch.push(request.kind());
        });

        assert_eq!(consumed, 0);
        assert!(batch.is_empty());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn batch_scanner_requires_exact_rfc_takethis_dot_terminator(
            mut prefix in vec(dangerous_takethis_body_bytes(), 0..32),
            mut suffix in vec(dangerous_takethis_body_bytes(), 0..32),
            near_miss in prop::sample::select(vec![
                b".\n".to_vec(),
                b".\r".to_vec(),
                b".\r ".to_vec(),
                b"..\r\n".to_vec(),
                b".body\r\n".to_vec(),
                b"\n.\r\n".to_vec(),
                b"\r.\r\n".to_vec(),
                b"\r\n.\n".to_vec(),
            ]),
        ) {
            // RFC 3977 section 3.1.1 reserves only "." CRLF as the command-continuation
            // terminator. Generated TAKETHIS bodies containing bare-LF, incomplete-CR, or
            // dot-stuffed near misses must not be exposed as complete commands:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
            remove_rfc_dot_terminators(&mut prefix);
            remove_rfc_dot_terminators(&mut suffix);
            let mut input = b"TAKETHIS <take@test>\r\n".to_vec();
            input.push(b'x');
            input.extend_from_slice(&prefix);
            input.extend_from_slice(&near_miss);
            input.extend_from_slice(&suffix);
            prop_assume!(find_dot_terminated_block_end(&input, b"TAKETHIS <take@test>\r\n".len()).is_none());
            input.extend_from_slice(b"QUIT\r\n");

            let mut batch = Vec::with_capacity(4);
            let consumed = for_each_request_line_in_batch(&input, 8, |request| {
                batch.push(request.kind());
            });

            prop_assert_eq!(consumed, 0, "{:?}", input);
            prop_assert!(batch.is_empty(), "{:?}", input);
        }

        #[test]
        fn batch_scanner_consumes_takethis_through_first_rfc_dot_terminator(
            mut body in vec(valid_takethis_body_bytes(), 0..48),
            trailer in "[A-Za-z0-9 ._-]{0,16}",
        ) {
            // RFC 3977 section 3.1.1 says the first "." CRLF line ends a TAKETHIS
            // continuation. The scanner must consume exactly through that dot line and
            // then allow the following request line to be parsed separately:
            // https://www.rfc-editor.org/rfc/rfc3977#section-3.1.1
            remove_rfc_dot_terminators(&mut body);
            body.insert(0, b'x');
            body.push(b'x');
            let mut input = b"TAKETHIS <take@test>\r\n".to_vec();
            input.extend_from_slice(&body);
            input.extend_from_slice(b"\r\n");
            input.extend_from_slice(b".\r\nQUIT\r\n");
            input.extend_from_slice(trailer.as_bytes());

            let mut batch = Vec::with_capacity(4);
            let consumed = for_each_request_line_in_batch(&input, 8, |request| {
                batch.push(request.kind());
            });

            prop_assert_eq!(batch, vec![RequestKind::TakeThis, RequestKind::Quit]);
            prop_assert_eq!(
                consumed,
                b"TAKETHIS <take@test>\r\n".len() + body.len() + b"\r\n.\r\nQUIT\r\n".len()
            );
        }
    }

    #[test]
    fn process_request_to_buffer_counts_and_returns_quit() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"ARTICLE <bench@nntpbench.local>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(process_request_to_buffer(
            RequestLine::parse(b"QUIT\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 2);
        assert_eq!(snapshot.article_requests, 1);
        assert!(output.starts_with(b"220 "));
        assert!(output.ends_with(b"205 closing connection\r\n"));
    }

    #[test]
    fn process_request_to_buffer_supports_negotiation_commands() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST ACTIVE\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST ACTIVE.TIMES\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST ACTIVE.TIMES comp.lang.*\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST NEWSGROUPS\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST NEWSGROUPS comp.lang.*\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST OVERVIEW.FMT\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST HEADERS\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LIST DISTRIB.PATS\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"HELP\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"MODE READER\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"DATE\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        let expected_prefix = [
            LIST_RESPONSE,
            LIST_ACTIVE_TIMES_RESPONSE,
            LIST_ACTIVE_TIMES_COMP_RESPONSE,
            LIST_NEWSGROUPS_RESPONSE,
            LIST_NEWSGROUPS_COMP_RESPONSE,
            LIST_OVERVIEW_FMT_RESPONSE,
            LIST_HEADERS_RESPONSE,
            LIST_DISTRIB_PATS_RESPONSE,
            HELP_RESPONSE,
            MODE_READER_RESPONSE,
        ]
        .concat();
        assert!(output.starts_with(&expected_prefix));
        assert_date_response(&output[expected_prefix.len()..]);
        assert_eq!(stats.snapshot().commands, 11);
    }

    #[test]
    fn process_request_to_buffer_supports_remaining_rfc_commands() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"POST\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"IHAVE <article@test>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"CHECK <article@test>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"TAKETHIS <article@test>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"AUTHINFO USER bench\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"AUTHINFO PASS bench\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"AUTHINFO SASL BENCH\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"AUTHINFO SASL BENCH AAA=BBB\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"STARTTLS\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        assert_eq!(
            output,
            [
                b"440 posting not permitted\r\n".as_slice(),
                b"435 article not wanted\r\n".as_slice(),
                b"502 command unavailable\r\n",
                b"502 command unavailable\r\n",
                b"483 command unavailable until TLS has been negotiated\r\n",
                b"483 command unavailable until TLS has been negotiated\r\n",
                b"502 command unavailable\r\n",
                b"504 base64 encoding error\r\n",
                b"502 command unavailable\r\n",
            ]
            .concat()
        );
        assert_eq!(stats.snapshot().commands, 9);
    }

    #[test]
    fn process_request_to_buffer_supports_overview_commands() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"OVER 1-10\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"OVER <overview@test>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XOVER 1-10\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"HDR Subject 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"HDR Message-ID 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XHDR Subject 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XHDR Message-ID 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        assert_eq!(
            output,
            [
                OVER_ALL_RESPONSE,
                OVER_MESSAGE_ID_RESPONSE,
                OVER_ALL_RESPONSE,
                HDR_SUBJECT_1_RESPONSE,
                HDR_MESSAGE_ID_1_RESPONSE,
                XHDR_SUBJECT_1_RESPONSE,
                XHDR_MESSAGE_ID_1_RESPONSE,
            ]
            .concat()
        );
        assert_eq!(stats.snapshot().commands, 7);
    }

    #[test]
    fn process_request_to_buffer_supports_group_navigation_commands() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"GROUP alt.test\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LISTGROUP\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LISTGROUP comp.lang.rust\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LISTGROUP 1-\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LISTGROUP 2-3\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LISTGROUP example.valid\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"LAST\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"NEXT\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        assert_eq!(
            output,
            [
                GROUP_RESPONSE,
                LISTGROUP_RESPONSE,
                LISTGROUP_COMP_RESPONSE,
                b"411 no such newsgroup\r\n".as_slice(),
                b"411 no such newsgroup\r\n".as_slice(),
                b"411 no such newsgroup\r\n".as_slice(),
                LAST_RESPONSE,
                NEXT_RESPONSE
            ]
            .concat()
        );
        assert_eq!(stats.snapshot().commands, 8);
    }

    #[test]
    fn process_request_to_buffer_supports_discovery_commands() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"NEWGROUPS 231231 235959 GMT\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"NEWNEWS alt.* 231231 235959 GMT\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        assert_eq!(output, [NEWGROUPS_RESPONSE, NEWNEWS_RESPONSE].concat());
        assert_eq!(stats.snapshot().commands, 2);
    }

    #[test]
    fn process_request_to_buffer_supports_body_head_stat_capabilities_and_unknown() {
        let config = test_config();
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"BODY <body@test>\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"CAPABILITIES\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"HEAD 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"STAT 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XYZZY 1\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XY\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"XYZZY bad\0token\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 7);
        assert_eq!(snapshot.article_requests, 2);
        assert_eq!(snapshot.body_requests, 1);
        assert!(output.starts_with(b"222 "));
        assert!(
            output
                .windows(HEAD_RESPONSE.len())
                .any(|window| window == HEAD_RESPONSE)
        );
        assert!(
            output
                .windows(STAT_RESPONSE.len())
                .any(|window| window == STAT_RESPONSE)
        );
        assert!(
            output
                .windows(b"500 unknown command\r\n".len())
                .any(|window| window == b"500 unknown command\r\n")
        );
        assert!(output.ends_with(b"501 command syntax error\r\n501 command syntax error\r\n"));
    }

    #[test]
    fn process_request_to_buffer_uses_article_dir_for_article_family_responses() {
        let article_dir = unique_temp_dir("process-article-family");
        let response = b"220 2 <article.2@test> article follows\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n\r\n..dot line\r\nbody\r\n.\r\n";
        let path = article_id_tree_path(&article_dir, 2);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, response).unwrap();

        let mut args = test_args();
        args.article_dir = Some(article_dir.clone());
        let config = ServerConfig::from_args(args);
        let stats = Stats::new();
        let mut response_buffer = Vec::new();
        let mut output = Vec::new();

        assert!(!process_request_to_buffer(
            RequestLine::parse(b"ARTICLE 2\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"HEAD 2\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"BODY 2\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));
        assert!(!process_request_to_buffer(
            RequestLine::parse(b"STAT 2\r\n"),
            &config,
            &stats,
            &mut response_buffer,
            &mut output,
        ));

        let expected_head = b"221 2 <article.2@test> article retrieved\r\nSubject: stored\r\nFrom: Bench User <bench@nntpbench.local>\r\nNewsgroups: alt.test\r\nDate: Fri, 16 May 2026 12:00:00 +0000\r\n.\r\n";
        let expected_body = b"222 2 <article.2@test> body follows\r\n..dot line\r\nbody\r\n.\r\n";
        let expected_stat = b"223 2 <article.2@test> article retrieved\r\n";
        assert_eq!(
            output,
            [
                response,
                expected_head.as_slice(),
                expected_body.as_slice(),
                expected_stat.as_slice(),
            ]
            .concat()
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 4);
        assert_eq!(snapshot.article_requests, 3);
        assert_eq!(snapshot.bytes_sent, output.len() as u64);

        fs::remove_dir_all(article_dir).unwrap();
    }

    #[test]
    fn synchronous_hot_path_units_do_not_allocate() {
        let config = ServerConfig::from_args(test_args());
        let stats = Stats::new();
        let mut output = FixedWrite::<4096>::new();
        let segments = SegmentSet {
            ids: vec![MessageId::from_shared(Arc::<str>::from("<segment@test>")).unwrap()]
                .into_boxed_slice(),
            declared_sizes: vec![0].into_boxed_slice(),
        };
        let long_message = format!("<{}@example.test>", "a".repeat(235));
        let long_command = format!("ARTICLE {long_message}\r\n");
        assert!(long_command.len() <= MAX_COMMAND_LINE_BYTES);
        let mut command_lines = CommandLineBatch::default();
        let mut response_buffer = Vec::with_capacity(4096);
        let command = parse_command_line(long_command.as_bytes(), 0);
        command_lines.copy_line(0, long_command.as_bytes());
        assert_eq!(
            command_message_id(&command, &command_lines)
                .unwrap()
                .as_str(),
            long_message
        );

        assert_no_allocations(
            "request parse, scan, serialize, and generated response",
            || {
                let request = RequestLine::parse(b"BODY 1\r\n");
                assert_eq!(request.kind(), RequestKind::Body);

                let mut seen = 0;
                let consumed =
                    for_each_request_line_in_batch(b"ARTICLE 1\r\nBODY 2\r\n", 8, |_| {
                        seen += 1;
                    });
                assert_eq!(seen, 2);
                assert_eq!(consumed, b"ARTICLE 1\r\nBODY 2\r\n".len());

                output.clear();
                Request::body_number(42).unwrap().write_wire_to(&mut output);
                assert_eq!(output.as_slice(), b"BODY 42\r\n");

                let segment_request = client_request_for_command(
                    42,
                    0,
                    ClientCommandMix::Article,
                    false,
                    Some(&segments),
                    0,
                    1,
                )
                .unwrap();
                assert_eq!(
                    segment_request.message_id().map(MessageId::as_str),
                    Some("<segment@test>")
                );

                let response =
                    build_selected_article_response_into(&mut response_buffer, 2, &config);
                assert!(
                    response.starts_with(b"220 2 <article.2@nntpbench.local> article follows\r\n")
                );
                assert!(response.ends_with(DOT_TERMINATOR));
                response_buffer.clear();

                output.clear();
                assert!(!process_request_to_buffer(
                    request,
                    &config,
                    &stats,
                    &mut response_buffer,
                    &mut output,
                ));
                assert!(output.as_slice().starts_with(BODY_RESPONSE_PREFIX));
                assert!(output.as_slice().ends_with(DOT_TERMINATOR));
            },
        );
    }

    #[test]
    fn generated_response_descriptor_does_not_allocate() {
        assert_no_allocations("generated response descriptor construction", || {
            let response = GeneratedResponse::new(BODY_RESPONSE_PREFIX, 1024 * 1024);
            assert_eq!(response.prefix, BODY_RESPONSE_PREFIX);
            assert_eq!(response.target_bytes, 1024 * 1024);
        });
    }

    #[test]
    fn indexed_listgroup_range_formatting_does_not_allocate() {
        let index = benchmark_article_store_index();
        let mut response = Vec::with_capacity(256);
        let complete = listgroup_response_for_args_with_index_into(
            &mut response,
            b"alt.test 2-3",
            None,
            index,
        )
        .expect("indexed group must exist");
        assert_eq!(complete.as_bytes(), LISTGROUP_2_3_RESPONSE);
        response.clear();

        assert_no_allocations("indexed LISTGROUP range formatting", || {
            let complete = listgroup_response_for_args_with_index_into(
                &mut response,
                b"alt.test 2-3",
                None,
                index,
            )
            .expect("indexed group must exist");
            assert_eq!(complete.as_bytes(), LISTGROUP_2_3_RESPONSE);
            response.clear();
        });
    }

    #[test]
    fn command_line_batch_construction_does_not_allocate() {
        assert_no_allocations("command line batch construction", || {
            let batch = CommandLineBatch::default();
            assert!(batch.bytes.is_empty());
            assert!(batch.lines.is_empty());
            assert_eq!(batch.line_capacity_hint, MAX_SERVER_PIPELINE_DEPTH);
        });
    }

    #[test]
    fn load_path_helpers_do_not_allocate() {
        let mut request_buffer = Vec::with_capacity(128);
        let response = b"222 1 <bench.1@nntpbench.local> body follows\r\nbody line\r\n.\r\n";
        let mut response_buffer = response.to_vec();

        assert_no_allocations("load path helper construction", || {
            request_buffer.clear();
            bench_append_load_workload_request(
                &mut request_buffer,
                1,
                0,
                ClientCommandMix::Article,
            )
            .unwrap();
            assert_eq!(request_buffer, b"ARTICLE <bench.1@nntpbench.local>\r\n");

            let consumed =
                bench_load_response_scan_in_place(&mut response_buffer, RequestKind::Body).unwrap();
            assert_eq!(consumed, response.len());
        });
    }

    #[test]
    fn load_response_scan_accepts_empty_multiline_article() {
        let response = b"220 1 <article@test> article follows\r\n.\r\n";
        assert_eq!(
            bench_load_response_scan(response, RequestKind::Article).unwrap(),
            response.len()
        );
    }

    #[test]
    fn load_response_scan_preserves_adjacent_frames() {
        let first = b"220 1 <article@test> article follows\r\n.\r\n";
        let second = b"220 2 <article@test> article follows\r\n.\r\n";
        let mut buffer = first.to_vec();
        buffer.extend_from_slice(second);

        let consumed =
            bench_load_response_scan_in_place(&mut buffer, RequestKind::Article).unwrap();
        assert_eq!(consumed, first.len());
        assert_eq!(&buffer[consumed..], second);
    }

    #[test]
    fn benchmark_load_response_verifier_checks_message_identity() {
        let response = b"222 1 <article@test> body follows\r\nbody\r\n.\r\n";
        let expected = "<article@test>";
        let wrong = "<other@test>";

        assert_eq!(
            bench_load_response_verify_in_place(
                &mut response.to_vec(),
                RequestKind::Body,
                expected,
            )
            .unwrap(),
            response.len()
        );
        assert_eq!(
            bench_load_response_verify_in_place(&mut response.to_vec(), RequestKind::Body, wrong,)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn disjoint_load_session_verifies_the_message_id_it_puts_on_the_wire() {
        let mut args = test_fetch_args();
        args.connections = 2;
        args.total_clients = 2;
        args.verification_policy = LoadVerificationPolicy::Full;
        let config = LoadConfig::from_args(args).unwrap();
        let session = LoadSession::new(&config, 1, config.start_id, None);

        let expected = session.expected_message_id(config.start_id, 0).unwrap();

        assert_eq!(
            expected.as_ref().map(MessageId::as_str),
            Some("<bench.2@nntpbench.local>")
        );
    }

    #[test]
    fn load_verification_policy_samples_deterministically() {
        assert!(!LoadVerificationPolicy::None.verifies(0));
        assert!(LoadVerificationPolicy::Sampled.verifies(0));
        assert!(!LoadVerificationPolicy::Sampled.verifies(1));
        assert!(LoadVerificationPolicy::Sampled.verifies(100));
        assert!(LoadVerificationPolicy::Full.verifies(u64::MAX));
    }

    #[test]
    fn offered_load_histogram_is_bounded_and_tracks_percentiles() {
        let mut histogram =
            LatencyHistogram::new(Duration::from_millis(10), Duration::from_millis(1)).unwrap();
        histogram.record(Duration::from_millis(1));
        histogram.record(Duration::from_millis(100));

        assert_eq!(histogram.bin_count(), 10);
        assert_eq!(histogram.sample_count(), 2);
        assert_eq!(histogram.overflow_count(), 1);
        assert_eq!(histogram.percentile(0.5), Some(Duration::from_millis(1)));
        assert!(
            LatencyHistogram::new(Duration::from_secs(2_000), Duration::from_micros(1),).is_err()
        );

        let started = Instant::now();
        let schedule = OfferedLoadSchedule::new(100.0, started).unwrap();
        assert_eq!(schedule.interval(), Duration::from_millis(10));
        assert_eq!(schedule.deadline(0), started);
        assert_eq!(schedule.due_count(started), 1);
        assert_eq!(
            schedule.due_count(started.checked_add(Duration::from_millis(10)).unwrap()),
            2
        );
        assert_eq!(
            schedule.due_count(started.checked_sub(Duration::from_millis(1)).unwrap()),
            0
        );
        assert!(OfferedLoadSchedule::new(0.0, started).is_err());
        assert!(OfferedLoadSchedule::new(1e-20, started).is_err());
    }

    #[tokio::test]
    async fn offered_load_records_mixed_article_body_latency() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader.get_mut().write_all(b"200 ready\r\n").await.unwrap();
            for _ in 0..4 {
                let mut request = String::new();
                reader.read_line(&mut request).await.unwrap();
                if request.starts_with("ARTICLE") {
                    time::sleep(Duration::from_millis(20)).await;
                    let mut response = b"220 1 <article@test> article follows\r\n".to_vec();
                    response.extend_from_slice(&vec![b'x'; 8192]);
                    response.extend_from_slice(b"\r\n.\r\n");
                    reader.get_mut().write_all(&response).await.unwrap();
                } else {
                    reader
                        .get_mut()
                        .write_all(b"222 1 <body@test> body follows\r\nsmall\r\n.\r\n")
                        .await
                        .unwrap();
                }
            }
        });

        let mut args = test_fetch_args();
        args.connect = address;
        args.requests = 4;
        args.connections = 1;
        args.total_clients = 1;
        args.pipeline_depth = 2;
        args.command_mix = ClientCommandMix::Alternate;
        args.offered_rate = Some(1_000.0);
        args.setup_timeout_secs = 1;
        args.drain_timeout_secs = 1;
        let config = LoadConfig::from_args(args).unwrap();
        let outcome = LoadSession::new(&config, 0, config.start_id, config.requests)
            .run(Arc::new(Stats::new()), Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.scheduled_requests, 4);
        assert_eq!(outcome.issued_requests, 4);
        assert_eq!(outcome.completed_requests, 4);
        assert_eq!(
            outcome
                .schedule_delay_histogram
                .as_ref()
                .unwrap()
                .sample_count(),
            4
        );
        assert_eq!(
            outcome.latency_histogram.as_ref().unwrap().sample_count(),
            4
        );
        assert!(
            outcome
                .latency_histogram
                .as_ref()
                .unwrap()
                .percentile(0.95)
                .unwrap()
                >= Duration::from_millis(10)
        );
    }

    #[test]
    fn load_response_identity_policy_rejects_wrong_article_but_none_accepts() {
        let response = b"220 1 <actual@test> article follows\r\n.\r\n";

        let mut verifying = LoadResponseReader {
            buffer: response.to_vec(),
            start: 0,
            read_buffer_bytes: response.len(),
            max_response_bytes: response.len(),
        };
        let error = verifying
            .try_consume_response(RequestKind::Article, Some("<expected@test>"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let mut framing_only = LoadResponseReader {
            buffer: response.to_vec(),
            start: 0,
            read_buffer_bytes: response.len(),
            max_response_bytes: response.len(),
        };
        assert_eq!(
            framing_only
                .try_consume_response(RequestKind::Article, None)
                .unwrap(),
            Some(response.len())
        );
    }

    #[tokio::test]
    async fn load_response_reader_rejects_unterminated_response_at_bound() {
        let mut response = b"220 1 <article@test> body follows\r\n".to_vec();
        response.extend(std::iter::repeat_n(b'x', 32));
        let (mut writer, mut reader_stream) = tokio::io::duplex(64);
        let writer_task = tokio::spawn(async move {
            writer.write_all(&response).await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let mut response_reader = LoadResponseReader::new(8, 64);
        let error = response_reader
            .read_response(&mut reader_stream, RequestKind::Article, None)
            .await
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn load_response_reader_capacity_stays_bounded_as_articles_grow() {
        let mut measurements = Vec::new();

        for article_bytes in [1024_usize, 64 * 1024] {
            let mut response = b"220 1 <article@test> article follows\r\n".to_vec();
            response.extend(std::iter::repeat_n(b'x', article_bytes));
            response.extend_from_slice(b"\r\n.\r\n");
            let expected_len = response.len();
            let (mut writer, mut reader_stream) = tokio::io::duplex(128);
            let writer_task = tokio::spawn(async move {
                writer.write_all(&response).await.unwrap();
                writer.shutdown().await.unwrap();
            });

            let mut response_reader = LoadResponseReader::new(8, expected_len);
            let frame_len = response_reader
                .read_response(&mut reader_stream, RequestKind::Article, None)
                .await
                .unwrap();

            assert_eq!(frame_len, expected_len);
            measurements.push((
                response_reader.buffer.len(),
                response_reader.buffer.capacity(),
            ));
            writer_task.await.unwrap();
        }

        assert!(measurements[0].0 <= 16);
        assert!(measurements[1].0 <= 16);
        assert!(measurements[1].1 <= measurements[0].1 + 8);
    }

    #[test]
    fn mixed_load_requests_cycle_article_body_and_stat() {
        let mut buffer = Vec::new();
        for (id, verb, expected_kind) in [
            (0, "ARTICLE", RequestKind::Article),
            (1, "BODY", RequestKind::Body),
            (2, "STAT", RequestKind::Stat),
            (3, "ARTICLE", RequestKind::Article),
            (4, "BODY", RequestKind::Body),
            (5, "STAT", RequestKind::Stat),
        ] {
            buffer.clear();
            bench_append_load_workload_request(&mut buffer, id, id, ClientCommandMix::Mixed)
                .unwrap();
            assert_eq!(
                buffer,
                format!("{verb} <bench.{id}@nntpbench.local>\r\n").as_bytes()
            );
            assert_eq!(
                request_kind_for_client_command(id, ClientCommandMix::Mixed),
                expected_kind
            );
            let request =
                client_request_for_command(id, id, ClientCommandMix::Mixed, false, None, 0, 1)
                    .unwrap();
            assert_eq!(request.kind(), expected_kind);
        }
        let args = FetchArgs::try_parse_from(["nntpbench", "--command-mix", "mixed"]).unwrap();
        assert_eq!(args.command_mix, ClientCommandMix::Mixed);
    }

    #[test]
    fn throughput_command_mixes_stay_pipelinable() {
        for mix in [
            ClientCommandMix::Article,
            ClientCommandMix::Body,
            ClientCommandMix::Stat,
            ClientCommandMix::Alternate,
            ClientCommandMix::Mixed,
        ] {
            for id in 0..6 {
                let kind = request_kind_for_client_command(id, mix);
                assert!(
                    kind.coordination().allows_throughput_pipeline(),
                    "{mix:?} id {id} produced {kind:?}"
                );
                let mut buffer = Vec::new();
                bench_append_load_workload_request(&mut buffer, id, id, mix).unwrap();
                assert!(!buffer.is_empty());
            }
        }

        for kind in [
            RequestKind::Quit,
            RequestKind::ModeReader,
            RequestKind::StartTls,
            RequestKind::Post,
            RequestKind::Ihave,
            RequestKind::AuthInfo,
            RequestKind::Group,
            RequestKind::Next,
        ] {
            assert!(
                !kind.coordination().allows_throughput_pipeline(),
                "{kind:?} must stay out of a throughput pipeline"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn server_uncorks_final_article_and_status_before_reading_next_batch() {
        for size in [768 * 1024, 1024 * 1024] {
            for flush in [false, true] {
                let mut args = test_args();
                args.payload_mode = PayloadMode::Yenc;
                args.article_bytes = size;
                args.flush = flush;
                let config = Arc::new(ServerConfig::from_args(args));
                let message_id = MessageId::from_borrowed("<article.1@nntpbench.local>").unwrap();
                let mut expected = Vec::new();
                build_message_id_article_response_into(&mut expected, &message_id, &config);
                expected
                    .extend_from_slice(b"223 0 <article.1@nntpbench.local> article retrieved\r\n");

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (stream, peer) = listener.accept().await.unwrap();
                    probe_tx
                        .send(SockRef::from(&stream).try_clone().unwrap())
                        .unwrap();
                    serve_session(stream, peer, config, Arc::new(Stats::new()))
                        .await
                        .unwrap();
                });
                let mut client = TcpStream::connect(address).await.unwrap();
                read_greeting(&mut client).await.unwrap();
                let probe = probe_rx.await.unwrap();
                client
                    .write_all(
                        b"ARTICLE <article.1@nntpbench.local>\r\nSTAT <article.1@nntpbench.local>\r\n",
                    )
                    .await
                    .unwrap();
                let mut received = vec![0; expected.len()];
                time::timeout(Duration::from_secs(5), client.read_exact(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    received == expected,
                    "batch bytes differ at {:?}",
                    received.iter().zip(&expected).position(|(a, b)| a != b)
                );
                // A timer flush can deliver bytes while TCP_CORK is still set.
                assert!(!probe.tcp_cork().unwrap());
                drop(client);
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn load_mixed_yenc_pipeline_counts_multiline_and_single_line_responses() {
        for size in [768 * 1024, 1024 * 1024] {
            for (start_id, verification) in [
                (0, LoadVerificationPolicy::None),
                (1, LoadVerificationPolicy::Sampled),
                (2, LoadVerificationPolicy::Full),
            ] {
                let mut server_args = test_args();
                server_args.payload_mode = PayloadMode::Yenc;
                server_args.article_bytes = size;
                server_args.body_bytes = size;
                let server_config = Arc::new(ServerConfig::from_args(server_args));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (stream, peer) = listener.accept().await.unwrap();
                    serve_session(stream, peer, server_config, Arc::new(Stats::new()))
                        .await
                        .unwrap();
                });
                let mut args = test_fetch_args();
                args.connect = address;
                args.requests = 12;
                args.command_mix = ClientCommandMix::Mixed;
                args.start_id = start_id;
                args.workload_policy = LoadWorkloadPolicy::Repeat;
                args.verification_policy = verification;
                args.pipeline_depth = 7;
                let config = LoadConfig::from_args(args).unwrap();
                let stats = Arc::new(Stats::new());
                let outcome = LoadSession::new(&config, 0, start_id, config.requests)
                    .run(stats.clone(), Arc::new(AtomicBool::new(false)))
                    .await
                    .unwrap();
                server.await.unwrap();
                let snapshot = stats.snapshot();
                assert_eq!(snapshot.commands, 12);
                assert_eq!(snapshot.article_requests, 4);
                assert_eq!(snapshot.body_requests, 4);
                assert_eq!(snapshot.errors, 0);
                assert_eq!(outcome.incomplete_requests, 0);
                assert_eq!(outcome.timed_out_connections, 0);
                let manifest: serde_json::Value = serde_json::from_str(&render_load_manifest(
                    &config,
                    snapshot,
                    &outcome,
                    Duration::from_secs(1),
                    0.0,
                    0,
                ))
                .unwrap();
                assert_eq!(manifest["results"]["stat_responses"], 4);
            }
        }
    }

    #[tokio::test]
    async fn load_mixed_yenc_reader_preserves_packed_status_and_body_boundaries() {
        for size in [768 * 1024, 1024 * 1024] {
            let mut args = test_args();
            args.payload_mode = PayloadMode::Yenc;
            args.article_bytes = size;
            args.body_bytes = size;
            let config = ServerConfig::from_args(args);
            let status = b"223 1 <article.1@nntpbench.local> article retrieved\r\n";
            let frames = [
                (RequestKind::Stat, status.as_slice()),
                (RequestKind::Article, config.article_response()),
                (RequestKind::Stat, status.as_slice()),
                (RequestKind::Body, config.body_response()),
                (RequestKind::Stat, status.as_slice()),
            ];
            let packed: Vec<u8> = frames
                .iter()
                .flat_map(|(_, bytes)| bytes.iter().copied())
                .collect();
            for read_bytes in [64 * 1024, 256 * 1024, packed.len()] {
                let mut stream = packed.as_slice();
                let mut reader = LoadResponseReader::new(read_bytes, packed.len());
                for (kind, frame) in frames {
                    assert_eq!(
                        reader.read_response(&mut stream, kind, None).await.unwrap(),
                        frame.len()
                    );
                }
                assert!(stream.is_empty());
                assert_eq!(reader.start, reader.buffer.len());
            }
        }
    }

    #[tokio::test]
    async fn load_streaming_yenc_preserves_packed_responses_and_reuses_capacity() {
        for size in [768 * 1024, 1024 * 1024] {
            let mut args = test_args();
            args.payload_mode = PayloadMode::Yenc;
            args.article_bytes = size;
            let config = ServerConfig::from_args(args);
            let source = config.article_response().repeat(3);
            for chunk_bytes in [256, 16 * 1024, 64 * 1024, 256 * 1024] {
                let mut buffer = Vec::with_capacity(chunk_bytes);
                let consumed = bench_load_streaming_responses(
                    &source,
                    &mut buffer,
                    chunk_bytes,
                    RequestKind::Article,
                    3,
                )
                .await
                .unwrap();
                assert_eq!(consumed, source.len());
                let capacity = buffer.capacity();
                assert!(capacity <= chunk_bytes * 2);
                let consumed = bench_load_streaming_responses(
                    &source,
                    &mut buffer,
                    chunk_bytes,
                    RequestKind::Article,
                    3,
                )
                .await
                .unwrap();
                assert_eq!(consumed, source.len());
                assert_eq!(buffer.capacity(), capacity);
            }
        }
    }

    #[tokio::test]
    async fn load_read_uses_existing_spare_capacity_before_growth() {
        let mut reader = LoadProbeReader::new(&[b'x'; 512]);
        let mut buffer = Vec::with_capacity(1024);
        buffer.resize(768, b'p');

        let read = read_into_load_buffer(&mut reader, &mut buffer, 512)
            .await
            .unwrap();

        assert_eq!(read, 256);
        assert_eq!(reader.max_requested, 256);
        assert_eq!(buffer.capacity(), 1024);
        assert_eq!(buffer.len(), 1024);
    }

    #[test]
    fn load_config_rejects_zero_max_response_bytes() {
        let mut args = test_fetch_args();
        args.max_response_bytes = 0;

        let error = LoadConfig::from_args(args).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn load_response_reader_rejects_overlong_initial_line() {
        let mut response = b"220 ".to_vec();
        response.extend(std::iter::repeat_n(
            b'x',
            protocol::MAX_INITIAL_RESPONSE_LINE_BYTES,
        ));
        let mut response_reader = LoadResponseReader::new(8, usize::MAX);
        response_reader.buffer = response;

        let error = response_reader
            .try_consume_response(RequestKind::Article, None)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn load_response_scan_rejects_command_incompatible_success() {
        let response = b"222 1 <article@test> body follows\r\n.\r\n";
        let error = bench_load_response_scan(response, RequestKind::Article).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn load_response_scan_rejects_malformed_status_line() {
        let error = bench_load_response_scan(b"not an NNTP response\r\n", RequestKind::Article)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn synthetic_workload_policies_map_request_ids_explicitly() {
        assert_eq!(
            synthetic_request_id(10, 2, 3, 4, LoadWorkloadPolicy::Disjoint),
            24
        );
        assert_eq!(
            synthetic_request_id(10, 2, 3, 4, LoadWorkloadPolicy::Shared),
            13
        );
        assert_eq!(
            synthetic_request_id(10, 2, 3, 4, LoadWorkloadPolicy::Repeat),
            10
        );
    }

    #[test]
    fn disjoint_workload_rejects_out_of_range_process_shard() {
        let mut args = test_fetch_args();
        args.connections = 2;
        args.client_offset = 1;
        args.total_clients = 2;

        let error = LoadConfig::from_args(args).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn shared_and_repeat_workloads_allow_deliberate_overlap() {
        for workload_policy in [LoadWorkloadPolicy::Shared, LoadWorkloadPolicy::Repeat] {
            let mut args = test_fetch_args();
            args.connections = 2;
            args.client_offset = 1;
            args.total_clients = 2;
            args.workload_policy = workload_policy;

            let config = LoadConfig::from_args(args).unwrap();
            assert_eq!(config.workload_policy, workload_policy);
        }
    }

    #[tokio::test]
    async fn stalled_load_response_is_bounded_by_drain_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"200 ready\r\n").await.unwrap();
            let mut request = [0_u8; 512];
            let read = stream.read(&mut request).await.unwrap();
            assert!(read > 0);
            time::sleep(Duration::from_secs(2)).await;
        });

        let mut args = test_fetch_args();
        args.connect = address;
        args.requests = 1;
        args.total_clients = 1;
        args.setup_timeout_secs = 1;
        args.drain_timeout_secs = 1;
        let config = LoadConfig::from_args(args).unwrap();
        let stats = Arc::new(Stats::new());
        let started = Instant::now();

        let outcome = LoadSession::new(&config, 0, config.start_id, config.requests)
            .run(stats, Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();

        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(outcome.timed_out_connections, 1);
        assert_eq!(outcome.incomplete_requests, 1);
        server.abort();
    }

    #[tokio::test]
    async fn stalled_load_setup_is_bounded_by_setup_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            time::sleep(Duration::from_secs(2)).await;
        });

        let mut args = test_fetch_args();
        args.connect = address;
        args.requests = 1;
        args.total_clients = 1;
        args.setup_timeout_secs = 1;
        args.drain_timeout_secs = 1;
        let config = LoadConfig::from_args(args).unwrap();
        let started = Instant::now();

        let outcome = LoadSession::new(&config, 0, config.start_id, config.requests)
            .run(Arc::new(Stats::new()), Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();

        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(outcome.timed_out_connections, 1);
        assert_eq!(outcome.incomplete_requests, 0);
        server.abort();
    }

    #[tokio::test]
    async fn orderly_load_drain_reports_completed_in_flight_work() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"200 ready\r\n").await.unwrap();
            let mut request = [0_u8; 512];
            let read = stream.read(&mut request).await.unwrap();
            assert!(read > 0);
            time::sleep(Duration::from_millis(50)).await;
            stream
                .write_all(b"220 1 <article@test> article follows\r\n.\r\n")
                .await
                .unwrap();
        });

        let mut args = test_fetch_args();
        args.connect = address;
        args.requests = 1;
        args.total_clients = 1;
        args.setup_timeout_secs = 1;
        args.drain_timeout_secs = 1;
        let config = LoadConfig::from_args(args).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_task = stop.clone();
        let stopper = tokio::spawn(async move {
            time::sleep(Duration::from_millis(10)).await;
            stop_for_task.store(true, Ordering::Release);
        });

        let outcome = LoadSession::new(&config, 0, config.start_id, config.requests)
            .run(Arc::new(Stats::new()), stop)
            .await
            .unwrap();

        stopper.await.unwrap();
        server.await.unwrap();
        assert_eq!(outcome.drained_requests, 1);
        assert_eq!(outcome.incomplete_requests, 0);
        assert_eq!(outcome.timed_out_connections, 0);
    }

    #[tokio::test]
    async fn server_publishes_session_stats_before_client_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new());
        let server_stats = stats.clone();
        let server = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            serve_session(stream, peer_addr, test_config(), server_stats).await
        });

        let mut client = TcpStream::connect(address).await.unwrap();
        let mut greeting = vec![0_u8; GREETING.len()];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, GREETING);
        client.write_all(b"CAPABILITIES\r\n").await.unwrap();
        let mut response = vec![0_u8; CAPABILITIES_RESPONSE.len()];
        client.read_exact(&mut response).await.unwrap();

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.commands, 1);
        assert_eq!(
            snapshot.bytes_sent,
            (GREETING.len() + response.len()) as u64
        );

        client.shutdown().await.unwrap();
        server.await.unwrap().unwrap();
        let final_snapshot = stats.snapshot();
        assert_eq!(final_snapshot.commands, 1);
        assert_eq!(
            final_snapshot.bytes_sent,
            (GREETING.len() + response.len()) as u64
        );
    }

    #[tokio::test]
    async fn await_with_reusable_timeout_completes_ready_and_pending_futures_and_enforces_deadline()
    {
        let mut sleep = std::pin::pin!(time::sleep(Duration::from_secs(1)));

        let ready =
            await_with_reusable_timeout(&mut sleep, Duration::from_secs(1), async { 42 }).await;
        assert_eq!(ready, Ok(42));

        let mut polled_once = false;
        let deferred = await_with_reusable_timeout(
            &mut sleep,
            Duration::from_secs(1),
            poll_fn(|cx| {
                if polled_once {
                    std::task::Poll::Ready(99)
                } else {
                    polled_once = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }),
        )
        .await;
        assert_eq!(deferred, Ok(99));

        let expired = await_with_reusable_timeout(
            &mut sleep,
            Duration::from_millis(10),
            std::future::pending::<()>(),
        )
        .await;
        assert!(expired.is_err());
    }

    #[tokio::test]
    async fn offered_load_reads_fast_responses_without_waiting_for_next_batch_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader.get_mut().write_all(b"200 ready\r\n").await.unwrap();
            for _ in 0..4 {
                let mut request = String::new();
                reader.read_line(&mut request).await.unwrap();
                reader
                    .get_mut()
                    .write_all(b"223 1 <stat@test> status\r\n")
                    .await
                    .unwrap();
            }
        });

        let mut args = test_fetch_args();
        args.connect = address;
        args.requests = 4;
        args.connections = 1;
        args.total_clients = 1;
        args.pipeline_depth = 64;
        args.command_mix = ClientCommandMix::Stat;
        args.offered_rate = Some(20.0);
        args.setup_timeout_secs = 1;
        args.drain_timeout_secs = 1;
        let config = LoadConfig::from_args(args).unwrap();
        let outcome = LoadSession::new(&config, 0, config.start_id, config.requests)
            .run(Arc::new(Stats::new()), Arc::new(AtomicBool::new(false)))
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.completed_requests, 4);
        assert!(
            outcome
                .latency_histogram
                .as_ref()
                .unwrap()
                .percentile(0.95)
                .unwrap()
                < Duration::from_millis(25)
        );
    }

    #[tokio::test]
    async fn vectored_body_response_matches_buffered_builder_for_small_and_large_bodies() {
        let message_id = MessageId::from_borrowed("<body.vectored@nntpbench.local>").unwrap();
        for body_bytes in [64, 16_384] {
            let mut args = test_args();
            args.body_bytes = body_bytes;
            let config = ServerConfig::from_args(args);

            let mut expected_buf = Vec::new();
            let expected =
                build_message_id_body_response_into(&mut expected_buf, &message_id, &config)
                    .to_vec();

            let mut actual = Vec::new();
            let mut pending = PendingWrite::new(65_536);
            let mut response_buf = Vec::new();
            let mut session_stats = SessionStats::default();
            write_body_response_vectored(
                &mut actual,
                &NoopCork,
                &mut pending,
                &mut response_buf,
                0,
                message_id.as_str(),
                &config,
                &mut session_stats,
            )
            .await
            .unwrap();
            pending.flush(&mut actual).await.unwrap();

            assert_eq!(actual, expected);
            assert_eq!(session_stats.bytes_sent, expected.len() as u64);
        }
    }
}

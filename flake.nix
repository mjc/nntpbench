{
  description = "nntpbench - mock NNTP server/client benchmark tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = {
    nixpkgs,
    flake-utils,
    rust-overlay,
    ...
  }: let
    cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
    rustToolchainToml = builtins.fromTOML (builtins.readFile ./rust-toolchain.toml);
    rustVersion = rustToolchainToml.toolchain.channel;
  in
    flake-utils.lib.eachDefaultSystem (system: let
      pkgs = import nixpkgs {
        inherit system;
        overlays = [(import rust-overlay)];
      };

      rustToolchain = pkgs.rust-bin.stable.${rustVersion}.default.override {
        extensions = [
          "clippy"
          "llvm-tools-preview"
          "rust-analyzer"
          "rust-src"
          "rustfmt"
        ];
      };

      rustPlatform = pkgs.makeRustPlatform {
        cargo = rustToolchain;
        rustc = rustToolchain;
      };

      package = pkgs.callPackage ./nix/package.nix {
        inherit cargoToml rustPlatform;
      };

      cargoLlvmCov =
        if pkgs.stdenv.hostPlatform.isDarwin
        then pkgs.cargo-llvm-cov.overrideAttrs (_: {doCheck = false;})
        else pkgs.cargo-llvm-cov.override {
          inherit rustPlatform;
          llvmPackages_22 = pkgs.llvmPackages_23;
        };

      gungraunRunner = rustPlatform.buildRustPackage rec {
        pname = "gungraun-runner";
        version = "0.19.4";
        src = pkgs.fetchFromGitHub {
          owner = "gungraun";
          repo = "gungraun";
          rev = "v${version}";
          hash = "sha256-KWQ4wMNIdKY9FTmPd9ZdlSuCpQQBFhIKD2Ereo3JQaI=";
        };
        cargoHash = "sha256-+3toaUDLCmExC3EvNv1GEdUbHSBeShurp2Y+zvE/t0k=";
        cargoBuildFlags = ["-p" pname];
        cargoInstallFlags = ["-p" pname];
        doCheck = false;
      };
    in {
      apps.default = {
        type = "app";
        program = "${package}/bin/${cargoToml.package.name}";
        meta.description = "Run nntpbench";
      };

      formatter = pkgs.alejandra;

      devShells.default = pkgs.mkShell {
        packages =
          [
            rustToolchain
            cargoLlvmCov
            gungraunRunner
          ]
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            pkgs.coz
            pkgs.heaptrack
            pkgs.perf
            pkgs.strace
            pkgs.valgrind
          ];

        RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";

        shellHook = ''
          echo "nntpbench Rust environment"
          echo "  rustc: $(rustc --version)"
          echo "  cargo: $(cargo --version)"
          echo ""
          echo "Useful commands:"
          echo "  cargo build"
          echo "  cargo test"
          echo "  cargo fmt --check"
          echo "  cargo clippy --all-targets -- -D warnings"
          echo "  cargo llvm-cov --fail-under-lines 100 --summary-only"
          echo "  cargo bench --bench server_roundtrip"
          echo "  cargo bench --bench server_gungraun"
          echo "  ./scripts/profile-coz.sh"
          echo "  ./scripts/profile.sh"
          echo "  ./scripts/profile-client-bench.sh"
          echo "  ./scripts/profile-mem.sh"
          echo "  ./scripts/profile-latency.sh latency"
          echo "  ./scripts/profile-latency.sh async"
        '';
      };

      packages.default = package;
      packages.${cargoToml.package.name} = package;
    });
}

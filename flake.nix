{
  description = "Authoritative DNS for mesh peer aliases, backed by the local Tailscale and NetBird resolvers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Builds the dependencies in their own derivation, so CI caches and hosts
    # reuse them instead of recompiling every crate on each change.
    crane.url = "github:ipetkov/crane";
    # Prebuilt Rust standard libraries for the router's armv7 musl target,
    # so the static binary needs no cross-compiled toolchain.
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      crane,
      fenix,
      ...
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        inherit (pkgs) lib;
        craneLib = crane.mkLib pkgs;
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./src
          ];
        };
        commonArgs = {
          inherit src;
          strictDeps = true;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        mesh-dns = craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            meta = {
              description = "Authoritative DNS for mesh peer aliases";
              license = lib.licenses.gpl3Only;
              mainProgram = "mesh-dns";
              platforms = lib.platforms.linux;
            };
          }
        );

        # Static binary for OpenWrt on armv7 (Turris Omnia). rust-lld links
        # against the musl that ships with the target's standard library.
        armv7Target = "armv7-unknown-linux-musleabihf";
        armv7Toolchain =
          with fenix.packages.${system};
          combine [
            stable.cargo
            stable.rustc
            targets.${armv7Target}.stable.rust-std
          ];
        armv7Crane = craneLib.overrideToolchain armv7Toolchain;
        armv7Args = commonArgs // {
          CARGO_BUILD_TARGET = armv7Target;
          CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER = "rust-lld";
          CARGO_BUILD_RUSTFLAGS = "-C target-feature=+crt-static";
          doCheck = false;
        };
        mesh-dns-armv7 = armv7Crane.buildPackage (
          armv7Args
          // {
            pname = "mesh-dns-armv7";
            cargoArtifacts = armv7Crane.buildDepsOnly armv7Args;
            # It runs on a router with nothing but musl: no loader, no glibc.
            doInstallCheck = true;
            installCheckPhase = ''
              if ${pkgs.binutils-unwrapped}/bin/readelf -l $out/bin/mesh-dns | grep -q INTERP
              then
                echo "mesh-dns is dynamically linked" >&2
                exit 1
              fi
            '';
          }
        );

        python = pkgs.python3.withPackages (p: [ p.dnslib ]);
        # Every response to the fixed query set must match the recorded
        # golden file (docs/testing.md).
        golden =
          pkgs.runCommand "mesh-dns-golden"
            {
              nativeBuildInputs = [ python ];
            }
            ''
              python3 ${./tests/golden/run.py} \
                --golden ${./tests/golden/responses.json} \
                --rust ${mesh-dns}/bin/mesh-dns | tee $out
            '';
      in
      {
        packages = {
          default = mesh-dns;
          inherit mesh-dns mesh-dns-armv7;
        };

        checks = {
          inherit mesh-dns golden;
          clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets -- --deny warnings";
            }
          );
          fmt = craneLib.cargoFmt { inherit src; };
        };

        devShells.default = craneLib.devShell {
          packages = [ python ];
        };
      }
    )
    // {
      # Built by Circus for both Linux systems. The armv7 router binary is
      # cross-compiled from x86_64 only.
      hydraJobs = {
        x86_64-linux = {
          inherit (self.packages.x86_64-linux) mesh-dns mesh-dns-armv7;
          checks = self.checks.x86_64-linux;
        };
        aarch64-linux = {
          inherit (self.packages.aarch64-linux) mesh-dns;
          checks = self.checks.aarch64-linux;
        };
      };
    };
}

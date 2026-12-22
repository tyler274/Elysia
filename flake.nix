{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    fenix.url = "github:nix-community/fenix";
    fenix.inputs.nixpkgs.follows = "nixpkgs";
    elyos-formal.url = "github:tyler274/elysian-realm?dir=nix/formal-toolchain";
  };

  outputs = { self, nixpkgs, fenix, flake-utils, elyos-formal }:
    flake-utils.lib.eachDefaultSystem(system:
      let
        pkgs = import nixpkgs { inherit system; };
        # Pin the unpinned `channel = "nightly"` in rust-toolchain.toml to a dated
        # nightly manifest so the flake stays reproducible across daily rotations.
        # Date 2026-12-15 ships rustc 1.102.0-nightly (995a63205 2026-12-14).
        pinnedToolchainFile = builtins.toFile "rust-toolchain-pinned.toml" (
          builtins.replaceStrings
            [ ''channel = "nightly"'' ]
            [ ''channel = "nightly-2026-12-15"'' ]
            (builtins.readFile ./rust-toolchain.toml)
        );
        toolchain = fenix.packages.${system}.fromToolchainFile {
          file = pinnedToolchainFile;
          sha256 = "sha256-qHMEwlvlWvp7eM8rZ1W3xIBgqG/EGUdh/nGIB2h6BYk=";
        };
        shell = pkgs.mkShell ({
          buildInputs = (with pkgs; [
            binutils
            dosfstools
            e2fsprogs
            just
            jq
            lld
            mtools
            parted
            pkg-config
            python3
            python3Packages.virt-firmware
            pkgsCross.aarch64-embedded.stdenv.cc
            pkgsCross.aarch64-embedded.stdenv.cc.bintools
            qemu
            sbsigntool
            swtpm
            tpm2-tools
            toolchain
            minicom
            wget
          ]) ++ [ elyos-formal.packages.${system}.lean4 ];
        }
        # scripts/verify_uefi_secureboot.sh boots x86_64 q35 with this Secure Boot firmware.
        // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
          OVMF_CODE_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd";
          OVMF_VARS_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd";
        });

        elysiaCargoDeps = pkgs.rustPlatform.importCargoLock {
          lockFile = ./Cargo.lock;
          outputHashes = {
            "elymalloc-core-3.7.2" = "sha256-vo5O2PSQxbOvdcDhO0X2fF30kTM7Emr5ziMy+NRFG0Y=";
          };
        };

        elysiaSrc = pkgs.lib.cleanSourceWith {
          src = self;
          filter = path: type:
            let
              rel = pkgs.lib.removePrefix (toString self + "/") (toString path);
              top = builtins.head (pkgs.lib.splitString "/" rel);
            in
            !(builtins.elem top [ "build" "docs" "formal" "fuzz" "target" ".github" ".githooks" ".agents" ]);
        };

        elysiaKernelX86_64 = pkgs.stdenv.mkDerivation {
          pname = "elysia-kernel-x86_64";
          version = "0.1.0";
          src = elysiaSrc;
          cargoDeps = elysiaCargoDeps;

          nativeBuildInputs = [
            toolchain
            pkgs.rustPlatform.cargoSetupHook
            pkgs.binutils
            pkgs.lld
          ];

          CARGO_NET_OFFLINE = "true";

          buildPhase = ''
            runHook preBuild
            cargo build --offline --locked --release --target x86_64-unknown-none
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            install -d "$out/share/elysia"
            bin_name="$(awk '/^\[\[bin\]\]/{f=1;next} f && /^name =/{gsub(/"/,"",$3); print $3; exit}' crates/kernel/Cargo.toml)"
            install -m 0644 "target/x86_64-unknown-none/release/''${bin_name}" "$out/share/elysia/elysia-x86_64.elf"
            runHook postInstall
          '';

          dontStrip = true;
          dontPatchELF = true;
          dontFixup = true;
        };

        elysiaUefi = pkgs.stdenv.mkDerivation {
          pname = "elysia-uefi";
          version = "0.1.0";
          src = elysiaSrc;
          cargoDeps = elysiaCargoDeps;

          nativeBuildInputs = [
            toolchain
            pkgs.rustPlatform.cargoSetupHook
            pkgs.binutils
            pkgs.lld
          ];

          CARGO_NET_OFFLINE = "true";

          buildPhase = ''
            runHook preBuild
            bash ./scripts/build-uefi-x86_64.sh \
              --release \
              --kernel-elf "${elysiaKernelX86_64}/share/elysia/elysia-x86_64.elf" \
              --out "$TMPDIR/elysia-x86_64.efi"
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            install -d "$out/share/elysia"
            install -m 0644 "$TMPDIR/elysia-x86_64.efi" "$out/share/elysia/elysia-x86_64.efi"
            ln -s "${elysiaKernelX86_64}/share/elysia/elysia-x86_64.elf" "$out/share/elysia/elysia-x86_64.elf"
            runHook postInstall
          '';

          dontStrip = true;
          dontPatchELF = true;
          dontFixup = true;
        };
      in
      {
        devShells.default = shell;
        packages = pkgs.lib.optionalAttrs (system == "x86_64-linux") {
          elysia-kernel-x86_64 = elysiaKernelX86_64;
          elysia-uefi = elysiaUefi;
          default = elysiaUefi;
        };
      });
}

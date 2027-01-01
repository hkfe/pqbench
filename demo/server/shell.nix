# Tools for the demo server, from nixpkgs only (installs nothing system-wide).
# Used by demo/server/server.sh on NixOS (the devbox) and on Ubuntu after deploy-ubuntu.sh installed Nix.
{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  packages = with pkgs; [
    python3 openssl                       # Python's ssl module links nixpkgs' OpenSSL (>= 3.5: ML-KEM)
    llvmPackages.clang-unwrapped libbpf linuxHeaders bpftools
    iproute2 util-linux procps coreutils gawk gnugrep
  ];
  BPF_CFLAGS = "-I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include";
  hardeningDisable = [ "all" ];
}

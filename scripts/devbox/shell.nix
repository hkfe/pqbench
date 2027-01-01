# pqbench devbox shell (test 2, adam). Project-local; installs nothing system-wide.
{ pkgs ? import <nixpkgs> {} }:
pkgs.mkShell {
  packages = with pkgs; [
    rustc cargo rustfmt clippy gcc gnumake cmake pkg-config perl go
    llvmPackages.clang-unwrapped llvmPackages.llvm libbpf bpftools linuxHeaders elfutils zlib
    iproute2 tcpdump wireshark-cli ethtool iputils procps psmisc util-linux kmod
    python313 sqlite tmux git gzip pigz
  ];
  # pip wheels (numpy, matplotlib) need libstdc++/zlib at runtime on NixOS
  LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib pkgs.zlib ];
  BPF_CFLAGS = "-I${pkgs.libbpf}/include -I${pkgs.linuxHeaders}/include";
  hardeningDisable = [ "all" ];
}

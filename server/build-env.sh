# Build environment for this host — source before running cargo here:
#   . ./build-env.sh
# Why: the shared ~/.cargo home errors out, /tmp is a 512MB tmpfs (which
# broke the BoringSSL CMake build), and Go/libclang are not installed
# system-wide. Toolchain: rustc/cargo 1.100.1 from ~/.cargo/bin.
export CARGO_HOME="$HOME/workspace/pingora-proxy-manager/server/.cargo-home"
export PATH="$HOME/.cargo/bin:$HOME/workspace/tools/go/bin:$PATH"
# libclang for bindgen (boring-sys): prefer the vendored llvm18,
# fall back to a system LLVM when the vendored tree is absent
# (it disappeared once after a VM swap and broke the build).
if [ -e "$HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib/libclang.so" ]; then
  export LIBCLANG_PATH="$HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib"
  export BINDGEN_EXTRA_CLANG_ARGS="-resource-dir $HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib/clang/18"
else
  for _llvm in /usr/lib/llvm-23 /usr/lib/llvm-18 /usr/lib/llvm; do
    if ls "$_llvm"/lib/libclang*.so* >/dev/null 2>&1; then
      export LIBCLANG_PATH="$_llvm/lib"
      export BINDGEN_EXTRA_CLANG_ARGS="-resource-dir $_llvm/lib/clang/${_llvm##*-}"
      break
    fi
  done
fi
export LD_LIBRARY_PATH="${LIBCLANG_PATH:-}"
export TMPDIR="$HOME/workspace/pingora-proxy-manager/server/.tmp"
mkdir -p "$TMPDIR"

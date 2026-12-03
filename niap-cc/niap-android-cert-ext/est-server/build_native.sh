#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${SCRIPT_DIR}"

echo "=== Starting Native Build of libest ==="

JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

SSL_CONFIG_ARGS=()
if [ -n "${SSL_DIR:-}" ]; then
    SSL_CONFIG_ARGS+=("--with-ssl-dir=${SSL_DIR}")
elif [ "$(uname -s)" = "Darwin" ]; then
    for candidate in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3 /opt/homebrew/opt/openssl /usr/local/opt/openssl; do
        if [ -d "${candidate}/include/openssl" ]; then
            SSL_CONFIG_ARGS+=("--with-ssl-dir=${candidate}")
            echo "Using OpenSSL at: ${candidate}"
            break
        fi
    done
fi

mkdir -p build
cd build

if [ ! -d "libest" ]; then
    git clone --depth 1 --branch main https://github.com/cisco/libest.git libest
fi

cd libest
git rev-parse HEAD > ../LIBEST_COMMIT
echo "Cloned libest at commit: $(cat ../LIBEST_COMMIT)"

# Apply SHA-384 patch (portable BSD/GNU sed)
sed -i.bak 's/^default_md[[:space:]]*=.*/default_md     = sha384/' example/server/estExampleCA.cnf
rm -f example/server/estExampleCA.cnf.bak
echo "=== SHA setting verification ==="
grep -n "default_md" example/server/estExampleCA.cnf

# Patch configure.ac to remove duplicate AM_INIT_AUTOMAKE
awk 'BEGIN{n=0} /AM_INIT_AUTOMAKE/{n++; if(n==2)next} {print}' configure.ac > configure.ac.patched
mv configure.ac.patched configure.ac

# Create FIPS compat header & object for OpenSSL 3.x (which removed FIPS_mode / FIPS_mode_set)
cat > fips_compat.h << 'EOF'
#ifndef LIBEST_FIPS_COMPAT_H
#define LIBEST_FIPS_COMPAT_H
int FIPS_mode_set(int r);
int FIPS_mode(void);
#endif
EOF

# Run autotools
autoreconf --force --install --verbose 2>&1 | tail -5
./configure --disable-safec "${SSL_CONFIG_ARGS[@]}" \
    CFLAGS="-fsigned-char -include $(pwd)/fips_compat.h -Wno-error=implicit-function-declaration -Wno-error=deprecated-declarations"

# Build safe_c_stub
make -j"${JOBS}" -C safe_c_stub

# Inject FIPS compat stubs into libsafe_lib.a
printf 'int FIPS_mode_set(int r){(void)r;return 0;}\nint FIPS_mode(void){return 0;}\n' > fips_compat.c
cc -c -o fips_compat.o fips_compat.c
ar rcs safe_c_stub/lib/libsafe_lib.a fips_compat.o
echo "=== FIPS compat stubs injected into libsafe_lib.a ==="

# Build src and server
make -j"${JOBS}" -C src
make -j"${JOBS}" -C example/server

echo "=== Build artifact ==="
ls -lh example/server/.libs/estserver example/server/estserver 2>/dev/null || ls -lh example/server/estserver
file example/server/.libs/estserver 2>/dev/null || file example/server/estserver

echo "Native build complete! Binary is at build/libest/example/server/.libs/estserver"

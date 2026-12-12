#!/usr/bin/env bash
set -euo pipefail

# Native Ubuntu / WSL setup script for PrivShare inside this workspace

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"
cd "${PROJECT_DIR}"

echo "[1/5] Installing Ubuntu build and cryptographic prerequisites..."
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
    build-essential flex bison m4 wget git ca-certificates \
    libgmp-dev libssl-dev python3 python3-venv python3-dev

BUILD_DIR="/tmp/privshare_native_build"
mkdir -p "${BUILD_DIR}"

if [ ! -f /usr/local/lib/libpbc.so ]; then
    echo "[2/5] Building and installing Stanford PBC 1.0.0..."
    cd "${BUILD_DIR}"
    wget -q https://crypto.stanford.edu/pbc/files/pbc-1.0.0.tar.gz
    tar xzf pbc-1.0.0.tar.gz
    cd pbc-1.0.0
    ./configure LDFLAGS="-lgmp"
    make -j"$(nproc)"
    sudo make install
    sudo ldconfig
else
    echo "[2/5] PBC already installed in /usr/local/lib."
fi

VENV_DIR="${PRIVSHARE_VENV_DIR:-${HOME}/sac-env}"
if [ ! -d "${VENV_DIR}" ]; then
    echo "[3/5] Creating independent Python virtual environment at ${VENV_DIR}..."
    python3 -m venv "${VENV_DIR}"
fi

source "${VENV_DIR}/bin/activate"
pip install --upgrade pip wheel setuptools Cython
pip install -r "${PROJECT_DIR}/requirements.txt"

if ! python -c "import charm" 2>/dev/null; then
    echo "[4/5] Building and installing Charm-Crypto v0.63 into ${VENV_DIR}..."
    cd "${BUILD_DIR}"
    rm -rf charm
    git clone --branch dev https://github.com/JHUISI/charm.git
    cd charm
    git checkout b2db00be7adf681c6bc35d35be3682ba047b3577
    ./configure.sh --python="$(which python)"
    make -j"$(nproc)"
    make install
    sudo ldconfig || true
else
    echo "[4/5] Charm-Crypto already installed in ${VENV_DIR}."
fi

cd "${PROJECT_DIR}"
echo "[5/5] Initializing SQLite database and BSW07 CP-ABE parameters..."
python scripts/init_db.py
python scripts/init_crypto.py

echo "Setup complete! Set PRIVSHARE_SECRET_KEY and run: ${VENV_DIR}/bin/gunicorn -c gunicorn.conf.py app:app"

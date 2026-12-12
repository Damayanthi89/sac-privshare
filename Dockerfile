FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV LD_LIBRARY_PATH=/usr/local/lib

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    flex \
    libfl-dev \
    bison \
    m4 \
    wget \
    git \
    ca-certificates \
    libgmp-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt /build/requirements.txt
RUN pip install --no-cache-dir --upgrade pip setuptools wheel Cython \
    && pip install --no-cache-dir -r requirements.txt

RUN wget -q https://crypto.stanford.edu/pbc/files/pbc-1.0.0.tar.gz \
    && tar xzf pbc-1.0.0.tar.gz \
    && cd pbc-1.0.0 \
    && ./configure LDFLAGS="-lgmp" \
    && make -j2 \
    && make install \
    && ldconfig

# Build and install Charm-Crypto at the tested commit fixing underscore policy tokens & ABE integrity
RUN git clone --branch dev https://github.com/JHUISI/charm.git /build/charm \
    && cd /build/charm \
    && git checkout b2db00be7adf681c6bc35d35be3682ba047b3577 \
    && ./configure.sh \
    && make -j2 \
    && make install \
    && ldconfig

WORKDIR /app
COPY . /app

RUN mkdir -p /app/data /app/encrypted /app/keys \
    && chmod 700 /app/data /app/encrypted /app/keys

EXPOSE 10000

CMD ["sh", "-c", "if [ ! -f \"${PRIVSHARE_DATABASE:-privshare.db}\" ] || [ ! -f \"${PRIVSHARE_KEY_FOLDER:-keys}/abe_parameters.bin\" ]; then python scripts/init_db.py && python scripts/init_crypto.py && python scripts/seed_demo.py; fi && exec gunicorn -c gunicorn.conf.py --bind 0.0.0.0:${PORT:-10000} app:app"]

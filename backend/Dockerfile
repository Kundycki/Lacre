FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    pkg-config \
    libpqxx-dev \
    libssl-dev \
    libcurl4-openssl-dev \
    libasio-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && \
    cmake --build build -j

FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpqxx-7.8t64 \
    libssl3t64 \
    libcurl4t64 \
    ca-certificates \
    python3 \
    python3-pip \
    python3-fitz \
    libreoffice-writer-nogui \
    fonts-liberation \
    fonts-dejavu-core \
    && pip3 install --no-cache-dir --break-system-packages docxtpl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -r -u 10001 -m lacre
WORKDIR /app
COPY --from=builder /src/build/boveda_server /app/boveda_server
COPY scripts/watermark_pdf.py /app/scripts/watermark_pdf.py
COPY scripts/docx_template.py /app/scripts/docx_template.py
RUN chmod +x /app/scripts/watermark_pdf.py /app/scripts/docx_template.py

RUN mkdir -p /app/vault_storage && chown -R lacre:lacre /app
USER lacre

EXPOSE 8080
ENTRYPOINT ["/app/boveda_server"]
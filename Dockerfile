# nesca-rs — port of the original NESCA 3 network scanner to Rust.
# Packages the prebuilt amd64 binary from dist/ (use Dockerfile.multiarch for linux/arm64).
# Final default stage `runtime` is a minimal scratch rootfs with only the binary,
# glibc/X11/Wayland client libraries, CA roots and XKB data. HTTP(S) MJPEG
# camera playback is native; `runtime-camera` adds ffmpeg for RTSP playback.

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS debian-runtime

ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive

RUN if [ "${TARGETARCH:-amd64}" != "amd64" ]; then \
        echo "Dockerfile packages the prebuilt amd64 dist/nesca-rs; use Dockerfile.multiarch for linux/arm64" >&2; \
        exit 1; \
    fi \
    && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=20 update \
    && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=20 install -y --no-install-recommends \
        libx11-6 libx11-xcb1 libxcb1 libxcb-cursor0 libxcb-icccm4 libxcb-image0 \
        libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xkb1 \
        libxkbcommon0 libxkbcommon-x11-0 \
        libwayland-client0 libwayland-cursor0 \
        libxrandr2 libxi6 libxcursor1 libxinerama1 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --shell /bin/bash nesca \
    && mkdir -p /data /results \
    && chown nesca:nesca /data /results

COPY dist/nesca-rs /usr/local/bin/nesca-rs
RUN chmod 0755 /usr/local/bin/nesca-rs

# Optional larger image with ffmpeg for embedded camera playback in the container.
FROM debian-runtime AS runtime-camera
RUN apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=20 update \
    && apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=20 install -y --no-install-recommends ffmpeg xdg-utils xauth \
    && rm -rf /var/lib/apt/lists/*
ENV NESCA_DATA_DIR=/data \
    NESCA_OUTPUT_DIR=/results \
    HOME=/home/nesca \
    XAUTHORITY=/home/nesca/.Xauthority
WORKDIR /data
VOLUME ["/data", "/results"]
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/nesca-rs"]

# Prepare a minimal self-contained rootfs for the scratch runtime.
FROM debian-runtime AS rootfs
RUN mkdir -p /rootfs/usr/local/bin /rootfs/usr/lib/x86_64-linux-gnu /rootfs/usr/share \
             /rootfs/lib64 /rootfs/etc/ssl/certs /rootfs/data /rootfs/results /rootfs/home/nesca /rootfs/tmp \
    && cp -a /usr/local/bin/nesca-rs /rootfs/usr/local/bin/nesca-rs \
    && cp -a /usr/lib/x86_64-linux-gnu/. /rootfs/usr/lib/x86_64-linux-gnu/ \
    && rm -rf /rootfs/usr/lib/x86_64-linux-gnu/perl /rootfs/usr/lib/x86_64-linux-gnu/cmake \
    && cp -a /lib64/ld-linux-x86-64.so.2 /rootfs/lib64/ \
    && ln -s usr/lib /rootfs/lib \
    && cp -a /usr/share/X11 /rootfs/usr/share/ \
    && cp -a /usr/share/zoneinfo /rootfs/usr/share/ \
    && cp -a /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && printf 'root:x:0:0:root:/root:/bin/sh\nnesca:x:1000:1000:nesca:/home/nesca:/bin/sh\n' > /rootfs/etc/passwd \
    && printf 'root:x:0:\nnesca:x:1000:\n' > /rootfs/etc/group \
    && chmod 1777 /rootfs/tmp \
    && chown 1000:1000 /rootfs/data /rootfs/results /rootfs/home/nesca

# Default final stage: minimal image.
FROM scratch AS runtime
COPY --from=rootfs /rootfs/ /
ENV PATH=/usr/local/bin \
    NESCA_DATA_DIR=/data \
    NESCA_OUTPUT_DIR=/results \
    HOME=/home/nesca \
    XAUTHORITY=/home/nesca/.Xauthority
WORKDIR /data
VOLUME ["/data", "/results"]
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/nesca-rs"]

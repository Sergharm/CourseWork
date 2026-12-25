FROM debian:13-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    bubblewrap strace libqt6widgets6 qt6-qpa-plugins libsodium23 libelf1t64 libyara10 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /data
ENV LANG=C.UTF-8
ENV HOME=/data XDG_DATA_HOME=/data/profile
WORKDIR /data

FROM runtime AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ make cmake pkg-config qt6-base-dev libsodium-dev libelf-dev libyara-dev \
    && rm -rf /var/lib/apt/lists/*

FROM toolchain AS build
COPY --chown=10001:10001 . /src/
USER 10001:10001
RUN cmake -S /src -B /data/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /data/build --parallel 2 \
    && ctest --test-dir /data/build --output-on-failure \
    && cmake --install /data/build --prefix /data/package

FROM scratch AS bundle
COPY --from=build /data/package/ /

FROM runtime AS app
COPY --from=bundle / /opt/linuxsandbox/
USER 10001:10001
ENTRYPOINT ["/opt/linuxsandbox/LinuxSandbox"]
CMD ["--console"]

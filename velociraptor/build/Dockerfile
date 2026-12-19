FROM ubuntu:22.04
LABEL version="Velociraptor v0.77.5"
LABEL description="Velociraptor server in a Docker container"
COPY ./entrypoint .
RUN chmod +x entrypoint && \
    apt-get update && \
    apt-get install -y curl wget jq rsync && \
    mkdir -p /opt/velociraptor/linux /opt/velociraptor/mac /opt/velociraptor/windows && \
    BASE=https://github.com/Velocidex/velociraptor/releases/download/v0.77.5/velociraptor-v0.77.5 && \
    wget -O /tmp/linux.gz "$BASE-linux-amd64-musl.gz" && gunzip -c /tmp/linux.gz > /opt/velociraptor/linux/velociraptor && \
    wget -O /tmp/mac.gz "$BASE-darwin-amd64.gz" && gunzip -c /tmp/mac.gz > /opt/velociraptor/mac/velociraptor_client && \
    wget -O /tmp/win.gz "$BASE-windows-amd64.exe.gz" && gunzip -c /tmp/win.gz > /opt/velociraptor/windows/velociraptor_client.exe && \
    wget -O /opt/velociraptor/windows/velociraptor_client.msi "$BASE-windows-amd64.msi" && \
    rm -f /tmp/*.gz && \
    apt-get remove -y --purge wget && \
    apt-get clean
WORKDIR /velociraptor
CMD ["/entrypoint"]

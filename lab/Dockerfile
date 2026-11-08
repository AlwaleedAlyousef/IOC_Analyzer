FROM zeek/zeek:8.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends squid tcpdump curl python3 python3-dnslib python3-idna && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY ioc_analyzer /app/ioc_analyzer
COPY lab /app/lab
ENTRYPOINT ["/bin/bash", "/app/lab/run.sh"]

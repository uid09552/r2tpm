FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends swtpm swtpm-tools tpm2-tools && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /state
CMD ["swtpm","socket","--tpm2","--tpmstate","dir=/state","--server","type=tcp,port=2321,bindaddr=0.0.0.0","--ctrl","type=tcp,port=2322,bindaddr=0.0.0.0","--flags","not-need-init,startup-clear"]

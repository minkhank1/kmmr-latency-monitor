FROM node:20-slim

RUN apt-get update && apt-get install -y curl tar gzip ca-certificates && rm -rf /var/lib/apt/lists/*

# Install sing-box core for real proxy tunnel delay testing
RUN curl -L https://github.com/SagerNet/sing-box/releases/download/v1.10.1/sing-box-1.10.1-linux-amd64.tar.gz -o sb.tar.gz \
    && tar -xzf sb.tar.gz \
    && mv sing-box-1.10.1-linux-amd64/sing-box /usr/local/bin/sing-box \
    && chmod +x /usr/local/bin/sing-box \
    && rm -rf sb.tar.gz sing-box-1.10.1-linux-amd64

WORKDIR /app
COPY package.json ./
RUN npm install
COPY server.js ./

EXPOSE 7860
CMD ["node", "server.js"]

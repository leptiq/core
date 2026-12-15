FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p leptiq

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/leptiq /usr/local/bin/leptiq
# The default database (leptiq.db) and data dir are relative to this one.
# No LEPTIQ_* variables here: they would override a mounted config file.
WORKDIR /var/lib/leptiq
VOLUME /var/lib/leptiq
EXPOSE 8080
ENTRYPOINT ["leptiq"]
CMD ["serve"]

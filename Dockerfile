# A container image of the site, for a copy outside GitHub Pages.
# It does the steps of .github/workflows/pages.yml, without tools/contributors.py.
# The site stage reads the dates of the pages from git. Thus, the build context
# must contain the .git folder with the full history.

# 1. The demo crate: WASM, its JS glue, and the license notices.
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS wasm
RUN rustup target add wasm32-unknown-unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install cargo-about --locked --features cli --version 0.9.3
WORKDIR /src/demo
COPY demo/Cargo.toml demo/Cargo.lock ./
# The wasm-bindgen CLI must have the version of the wasm-bindgen crate in Cargo.lock.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install wasm-bindgen-cli --locked \
      --version "$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/[^0-9.]/, ""); print }' Cargo.lock)"
COPY demo/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/demo/target \
    cargo build --locked --release --target wasm32-unknown-unknown \
 && wasm-bindgen --target web --no-typescript --out-dir /out/wasm \
      target/wasm32-unknown-unknown/release/demo.wasm \
 && cargo about generate --locked --fail -o /out/wasm/notices.html about.hbs

# 2. The site: the pages and the machine indexes.
FROM --platform=$BUILDPLATFORM python:3-slim-bookworm AS site
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN git config --global --add safe.directory /src \
 && mkdir /site \
 && python3 tools/kind_hubs.py \
 && cp -r index.html 404.html robots.txt basics patterns wishlist reference tutorials how-to explanation search plan styles scripts images fonts /site/ \
 && python3 tools/site_index.py /site
COPY --from=wasm /out/wasm /site/wasm

# 3. The server.
FROM nginxinc/nginx-unprivileged:stable-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=site /site /usr/share/nginx/html
EXPOSE 8080

# Stage 1: compile ngx_http_geoip2_module against the exact installed nginx version.
# Pin reproducible: libmodsecurity 3.0.15 + OWASP CRS 4.26.0 (publicado 2026-05-20).
# Para actualizar a futuro: bump de este tag (ver hub.docker.com/r/owasp/modsecurity-crs/tags).
FROM owasp/modsecurity-crs:4.26.0-nginx-202605200705 AS builder

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential \
       git \
       libmaxminddb-dev \
       libpcre2-dev \
       zlib1g-dev \
       wget \
    && NGINX_VERSION=$(nginx -v 2>&1 | sed 's/.*\/\([0-9.]*\).*/\1/') \
    && echo "Building geoip2 module for nginx ${NGINX_VERSION}" \
    && git clone --depth=1 https://github.com/leev/ngx_http_geoip2_module.git /tmp/geoip2 \
    && wget -qO /tmp/nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    && tar -xzf /tmp/nginx.tar.gz -C /tmp \
    && cd /tmp/nginx-${NGINX_VERSION} \
    && ./configure --with-compat --add-dynamic-module=/tmp/geoip2 \
    && make modules \
    && cp objs/ngx_http_geoip2_module.so /usr/lib/nginx/modules/

# Stage 2: final image — copy only the compiled .so, install runtime dep, patch template.
# Pin reproducible: libmodsecurity 3.0.15 + OWASP CRS 4.26.0 (publicado 2026-05-20).
# Para actualizar a futuro: bump de este tag (ver hub.docker.com/r/owasp/modsecurity-crs/tags).
FROM owasp/modsecurity-crs:4.26.0-nginx-202605200705

USER root

COPY --from=builder /usr/lib/nginx/modules/ngx_http_geoip2_module.so /usr/lib/nginx/modules/

# Install only the runtime library; no build tools, no autoremove risk.
# apt-get upgrade aplica los parches de Debian posteriores a la imagen base
# (lo exige el escaneo de Trivy en CI). nginx queda retenido: el módulo geoip2
# se compiló contra esta versión exacta y no cargaría con otra.
RUN apt-mark hold nginx \
    && apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends libmaxminddb0 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i '1s/^/load_module modules\/ngx_http_geoip2_module.so;\n/' /etc/nginx/templates/nginx.conf.template

COPY modsecurity/modsecurity-override.conf /etc/modsecurity.d/zz-defenza-override.conf
COPY conf.d/generated.conf /etc/nginx/templates/conf.d/generated.conf.template
COPY conf.d/log-format.conf /etc/nginx/conf.d/00-log-format.conf
COPY conf.d/00-stub-status.conf /etc/nginx/conf.d/00-stub-status.conf

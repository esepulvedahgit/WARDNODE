# Stage 1: build Python dependencies
FROM python:3.12-slim-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# Stage 2: runtime image
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Sin Docker CLI ni Compose: la consola habla con Docker solo vía el SDK de
# Python (paquete `docker`). Todos los contenedores los levanta deploy-vps.sh.
# apt-get upgrade aplica los parches de seguridad de Debian publicados después
# de la imagen base (lo exige el escaneo de Trivy en CI).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1500 wardnode 2>/dev/null || true

# Copy Python packages from builder (no build tools included)
COPY --from=builder /install /usr/local

COPY . .

EXPOSE 5000

CMD ["gunicorn", "-c", "gunicorn.conf.py", "wsgi:app"]

FROM python:3.12-slim

# Environment keamanan & performa Python
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/app/data \
    PORT=5000

# Buat non-root group & user untuk menerapkan prinsip least privilege
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --home-dir /app --shell /usr/sbin/nologin appuser

WORKDIR /app

# Install dependensi terlebih dahulu agar layer caching optimal
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Salin source code dengan kepemilikan non-root user
COPY --chown=appuser:appgroup app.py ./
COPY --chown=appuser:appgroup templates ./templates
COPY --chown=appuser:appgroup static ./static

# Siapkan direktori data SQLite yang dapat ditulis oleh non-root user
RUN mkdir -p /app/data && chown -R appuser:appgroup /app/data

# Jalankan aplikasi sebagai non-root user
USER appuser

EXPOSE 5000

# Pemeriksaan kesehatan container
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('PORT', '5000'); urllib.request.urlopen('http://127.0.0.1:' + port + '/health', timeout=3)" || exit 1

# Gunakan Gunicorn WSGI server (bukan Flask development server)
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--timeout", "30", "app:app"]

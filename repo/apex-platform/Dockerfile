# Optional Nuclei support (untested in this image): run scripts/install_nuclei.sh inside the image and set APEX_NUCLEI_BIN / APEX_NUCLEI_TEMPLATES.
# NOT BUILT OR TESTED in the development environment (no Docker available there). Review before use.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY apex ./apex
RUN pip install --no-cache-dir . && useradd -m apex && mkdir -p /data && chown apex /data
USER apex
ENV APEX_DATABASE_URL=sqlite:////data/apex.db APEX_DATA_DIR=/data
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1
CMD ["apex", "serve", "--host", "0.0.0.0", "--port", "8000"]

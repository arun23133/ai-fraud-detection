FROM python:3.12-slim
WORKDIR /app
COPY fraud_engine ./fraud_engine
COPY pyproject.toml README.md ./
# Local/demo use only: the API has no authentication. Do not publish this
# port on an untrusted network.
ENV FRAUD_HOST=0.0.0.0 FRAUD_PORT=8766 FRAUD_DATA=/data/fraud.json
RUN mkdir -p /data && useradd --system --no-create-home appuser \
    && chown -R appuser /app /data
USER appuser
VOLUME ["/data"]
EXPOSE 8766
HEALTHCHECK --interval=30s --timeout=3s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8766/health', timeout=2)"
CMD ["python","-m","fraud_engine","serve","--seed-demo"]

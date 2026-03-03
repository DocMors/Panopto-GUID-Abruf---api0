FROM python:3.12-slim

RUN pip install --no-cache-dir \
  fastapi \
  "uvicorn[standard]" \
  python-multipart \
  pyyaml \
  requests \
  msal

# Code und Konfiguration nach /app/
WORKDIR /app
COPY main.py graph_client.py config.yaml ./

EXPOSE 8013
CMD ["python", "/app/main.py"]

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 TORCH_THREADS=1
WORKDIR /srv

# CPU-only PyTorch first (much smaller than the default CUDA build), then the rest
RUN pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.2,<3"
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY artifacts ./artifacts

RUN useradd --create-home appuser
USER appuser

ENV PORT=8000
EXPOSE 8000
# APK parsing can take a few seconds for large apps, hence the generous timeout
CMD exec gunicorn app.main:app --bind 0.0.0.0:${PORT} --workers ${WEB_CONCURRENCY:-2} --timeout 120

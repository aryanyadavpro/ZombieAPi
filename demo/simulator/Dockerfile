FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PYTHONUNBUFFERED=1
RUN pip install "httpx>=0.28.1,<1.0" \
    && groupadd --gid 10001 sim && useradd --uid 10001 --gid 10001 --no-create-home sim
WORKDIR /app
COPY simulate.py /app/simulate.py
USER 10001:10001
CMD ["python", "/app/simulate.py"]

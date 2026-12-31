FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PYTHONUNBUFFERED=1
RUN pip install "fastapi>=0.115.6,<1.0" "uvicorn>=0.32.1,<1.0" \
    && groupadd --gid 10001 demo && useradd --uid 10001 --gid 10001 --no-create-home demo
WORKDIR /app
COPY main.py /app/main.py
USER 10001:10001
EXPOSE 9000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9000"]

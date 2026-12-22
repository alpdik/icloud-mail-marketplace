FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir "mcp>=1.20,<2" "IMAPClient>=3.0,<4" "beautifulsoup4>=4.12,<5"
WORKDIR /app
COPY app/ /app/
USER 1001:1001
CMD ["python", "server.py"]

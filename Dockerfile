FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MIBS="" \
    TZ=Asia/Ho_Chi_Minh

RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping snmp tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
# Bảng mã hãng sản xuất theo MAC (Wireshark manuf). Không tải được thì vẫn chạy, chỉ thiếu tên hãng.
RUN python -c "import urllib.request as u; u.urlretrieve('https://www.wireshark.org/download/automated/data/manuf', '/app/manuf')" || echo "Bỏ qua manuf"

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:'+__import__('os').getenv('PORT','8000')+'/healthz')"
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

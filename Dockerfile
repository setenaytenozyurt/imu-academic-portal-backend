# 1. Resmi hafif Python imajını temel alıyoruz
FROM python:3.10-slim

# 2. Sunucu içinde çalışma dizini oluşturuyoruz
WORKDIR /app

# 3. Gerekli kütüphane listesini içeri kopyalıyoruz
COPY requirements.txt .

# 4. Bağımlılıkları yüklüyoruz
RUN pip install --no-cache-dir -r requirements.txt

# 5. Tüm proje kodlarını ve klasörleri içeri alıyoruz
COPY . .

# 6. FastAPI'nin çalışacağı portu dışarı açıyoruz
EXPOSE 8000

# 7. Uvicorn sunucusunu canlı modda tetikliyoruz
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
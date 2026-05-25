import os
import psycopg2
from dotenv import load_dotenv

# .env dosyasındaki değişkenleri yükle
load_dotenv()

def get_db_conn():
    try:
        # Docker veya Canlı Sunucu ortam değişkenlerini okur, yoksa yerel (fallback) değerleri baz alır
        db_host = os.getenv("DB_HOST", "localhost")
        db_user = os.getenv("DB_USER", "postgres")
        db_password = os.getenv("DB_PASSWORD", "epfjayxdogkbgumn") # .env yoksa varsayılan şifren
        db_name = os.getenv("DB_NAME", "imu_academic_portal") # Docker-compose ile eşitlendi
        db_port = os.getenv("DB_PORT", "5432")

        conn = psycopg2.connect(
            dbname=db_name,
            user=db_user,
            password=db_password,
            host=db_host,
            port=db_port
        )
        return conn
    except Exception as e:
        print(f"Veritabanı bağlantı hatası: {e}")
        return None
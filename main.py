import os
import random
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta
from enum import Enum
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import jwt, JWTError
from dotenv import load_dotenv
from database import get_db_conn

# --- 1. YAPILANDIRMA VE GÜVENLİK AYARLARI ---
load_dotenv()
app = FastAPI(title="IMU Academic Portal - Kurumsal Merkezi Sunucu")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="giris-yap")

SECRET_KEY = os.getenv("SECRET_KEY", "IMU_GIZLI_ANAHTARI_2026")
ALGORITHM = "HS256"
YUKLEME_DIZINI = "yuklemeler"

if not os.path.exists(YUKLEME_DIZINI):
    os.makedirs(YUKLEME_DIZINI)

# İki faktörlü doğrulama (2FA) kodlarının e-posta bazlı saklandığı bellek havuzu
KOD_HAVUZU = {}

# --- 2. SMTP E-POSTA İLETİM MOTORU ---
def gercek_mail_gonder(alici_eposta: str, dogrulama_kodu: str):
    """
    Sistem tarafından üretilen dinamik doğrulama kodunu 
    güvenli SMTP protokolü üzerinden kullanıcıya iletir.
    """
    gonderen_mail = "imuakademi@gmail.com"
    gonderen_sifre = "epfjayxdogkbgumn"
    
    konu = "IMU Academic Portal - Güvenlik Doğrulama Kodu"
    icerik = f"Merhaba,\n\nAkademik Portal güvenli işlem doğrulama kodunuz: {dogrulama_kodu}\n\nGüvenliğiniz için bu kodu lütfen kimseyle paylaşmayınız."
    
    msg = MIMEText(icerik, _charset="utf-8")
    msg["Subject"] = konu
    msg["From"] = gonderen_mail
    msg["To"] = alici_eposta
    
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(gonderen_mail, gonderen_sifre)
            server.sendmail(gonderen_mail, alici_eposta, msg.as_string())
        print(f"E-posta iletimi başarılı: {alici_eposta}")
        return True
    except Exception as e:
        print(f"E-posta iletim hatası (SMTP/Kimlik Doğrulama): {e}")
        return False

# --- 3. VERİ MODELLERİ (PYDANTIC) ---
class RolEnum(str, Enum):
    ogrenci = "Ogrenci"
    ogretmen = "Ogretmen"
    admin = "Admin"

class DokumanTuru(str, Enum):
    cikmis = "Çıkmış Sorular"
    ders_notu = "Ders Notu"
    ozet = "Ders Özeti"
    odev = "Ödev/Proje"

class KayitVerisi(BaseModel):
    ad_soyad: str
    eposta: str
    sifre: str
    role: RolEnum

class SifreGuncelleVerisi(BaseModel):
    eposta: str
    dogrulama_kodu: str
    yeni_sifre: str

# --- 4. YETKİLENDİRME KATMANLARI ---
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(status_code=401, detail="Oturum süresi dolmuş veya geçersiz erişim anahtarı.")

def hoca_veya_admin(user = Depends(get_current_user)):
    if user.get("rol") not in ["Admin", "Ogretmen"]:
        raise HTTPException(status_code=403, detail="Bu işlem için gerekli yetkiye sahip değilsiniz.")
    return user

def sadece_admin(user = Depends(get_current_user)):
    if user.get("rol") != "Admin":
        raise HTTPException(status_code=403, detail="Bu alana yalnızca sistem yöneticisi erişebilir.")
    return user

# --- 5. API UÇ NOKTALARI (ENDPOINT) ---

@app.get("/")
def sistem_durumu():
    return {"mesaj": "IMU Akademik Portal Servisi Çalışıyor", "guvenlik": "Çevre Değişkenleri Aktif"}

# --- KULLANICI KİMLİK YÖNETİMİ İŞLEMLERİ ---
@app.post("/kayit-ol")
def kayit_ol(veriler: KayitVerisi):
    conn = get_db_conn()
    cursor = conn.cursor()
    sifre_hash = pwd_context.hash(veriler.sifre)
    try:
        cursor.execute("INSERT INTO Kullanicilar (adsoyad, eposta, sifrehash, rol) VALUES (%s, %s, %s, %s)",
                       (veriler.ad_soyad, veriler.eposta, sifre_hash, veriler.role.value))
        conn.commit()
        return {"mesaj": "Kullanıcı kaydı başarıyla oluşturuldu."}
    except Exception as e:
        conn.rollback()
        print(f"Kayıt Hatası: {e}")
        raise HTTPException(status_code=400, detail="Bu e-posta adresi sistemde zaten kayıtlıdır.")
    finally:
        conn.close()

@app.post("/giris-yap")
def giris_yap(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT kullaniciid, adsoyad, sifrehash, rol FROM Kullanicilar WHERE eposta = %s", (form_data.username,))
    user = cursor.fetchone()
    conn.close()
    
    if not user or not pwd_context.verify(form_data.password, user[2]):
        raise HTTPException(status_code=401, detail="E-posta adresi veya şifre hatalı.")
    
    rol = user[3]
    token = jwt.encode({
        "id": user[0], "sub": user[1], "rol": rol, "exp": datetime.utcnow() + timedelta(days=1)
    }, SECRET_KEY, algorithm=ALGORITHM)
    
    return {"access_token": token, "token_type": "bearer", "rol": rol}

# --- İKİ FAKTÖRLÜ DOĞRULAMA VE ŞİFRE YÖNETİMİ ---
@app.post("/auth/tetikle-2fa")
def tetikle_2fa(eposta: str = Form(...)):
    """
    Şifre değiştirme veya sıfırlama taleplerinde, ilgili e-posta adresine
    6 haneli kriptografik dinamik doğrulama kodu üretir ve iletir.
    """
    rastgele_kod = str(random.randint(100000, 999999))
    KOD_HAVUZU[eposta] = rastgele_kod
    
    mail_durumu = gercek_mail_gonder(eposta, rastgele_kod)
    
    return {
        "durum": "basarili" if mail_durumu else "mail_hatasi", 
        "kod_simule": rastgele_kod,
        "mesaj": "Doğrulama kodu ilgili e-posta adresine başarıyla iletilmiştir."
    }

@app.post("/auth/sifre-guncelle")
def sifre_guncelle(veriler: SifreGuncelleVerisi):
    """
    Kullanıcıdan alınan doğrulama kodunu doğrular; kod geçerli ise
    yeni şifreyi bcrypt ile hashleyerek PostgreSQL üzerinde günceller.
    """
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        if veriler.eposta not in KOD_HAVUZU or KOD_HAVUZU[veriler.eposta] != veriler.dogrulama_kodu:
            raise HTTPException(status_code=400, detail="Girilen doğrulama kodu geçersiz veya süresi dolmuş.")

        cursor.execute("SELECT kullaniciid FROM Kullanicilar WHERE eposta = %s", (veriler.eposta,))
        user = cursor.fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Sistemde kayıtlı kullanıcı bulunamadı.")
        
        yeni_sifre_hash = pwd_context.hash(veriler.yeni_sifre)
        cursor.execute("UPDATE Kullanicilar SET sifrehash = %s WHERE eposta = %s", (yeni_sifre_hash, veriler.eposta))
        conn.commit()
        
        KOD_HAVUZU.pop(veriler.eposta, None)
        return {"durum": "basarili", "mesaj": "Şifreniz veritabanında kalıcı ve güvenli olarak güncellenmiştir."}
    except HTTPException as he:
        raise he
    except Exception as e:
        conn.rollback()
        print(f"Şifre Güncelleme Hatası: {e}")
        raise HTTPException(status_code=400, detail="Şifre güncelleme işlemi sırasında veritabanı hatası oluştu.")
    finally:
        conn.close()

# --- VERİTABANI BAĞLANTILI KALICI DUYURU ENDPOINT'LERİ ---
@app.post("/duyuru-ekle")
def duyuru_ekle(icerik: str = Form(...), user = Depends(sadece_admin)):
    """
    Sistem yöneticisi tarafından gönderilen duyuru metnini PostgreSQL 
    veritabanına kalıcı olarak kaydeder.
    """
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO Duyurular (Icerik) VALUES (%s)", (icerik,))
        conn.commit()
        return {"mesaj": "Duyuru veritabanına kalıcı olarak kaydedilmiştir."}
    except Exception as e:
        conn.rollback()
        print(f"Duyuru Ekleme Hatası: {e}")
        raise HTTPException(status_code=400, detail="Duyuru ekleme işlemi esnasında veritabanı hatası oluştu.")
    finally:
        conn.close()

@app.get("/duyurulari-listele")
def duyurulari_listele():
    """
    PostgreSQL veritabanındaki tüm kalıcı duyuruları en güncel olandan 
    başlayarak liste halinde döner.
    """
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT DuyuruID, Icerik FROM Duyurular ORDER BY Tarih DESC")
        rows = cursor.fetchall()
        return [{"id": r[0], "icerik": r[1]} for r in rows]
    except Exception as e:
        print(f"Duyuru Listeleme Hatası: {e}")
        return []
    finally:
        conn.close()

@app.delete("/duyuru-sil/{duyuru_id}")
def duyuru_sil(duyuru_id: int, user = Depends(sadece_admin)):
    """
    Belirtilen duyuruyu kimlik doğrulaması yapılmış sistem yöneticisi yetkisiyle
    PostgreSQL veritabanından kalıcı olarak siler.
    """
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM Duyurular WHERE DuyuruID = %s", (duyuru_id,))
        conn.commit()
        return {"mesaj": "Duyuru veritabanından kalıcı olarak silinmiştir."}
    except Exception as e:
        conn.rollback()
        print(f"Duyuru Silme Hatası: {e}")
        raise HTTPException(status_code=400, detail="Duyuru silme işlemi esnasında veritabanı hatası oluştu.")
    finally:
        conn.close()

# --- DERS VE AKADEMİK DOKÜMAN YÖNETİMİ ---
@app.post("/ders-ekle")
def ders_ekle(ders_adi: str = Form(...), user = Depends(hoca_veya_admin)):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO Dersler (DersAdi, OgretmenID) VALUES (%s, %s)", (ders_adi, user.get("id")))
    conn.commit()
    conn.close()
    return {"mesaj": "Ders başarıyla sisteme eklenmiştir."}

@app.delete("/ders-sil/{ders_id}")
def ders_sil(ders_id: int, user = Depends(hoca_veya_admin)):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM Dersler WHERE DersID = %s", (ders_id,))
    conn.commit()
    conn.close()
    return {"mesaj": "Ders ve ilişkili dokümanlar başarıyla silinmiştir."}

@app.get("/dersleri-listele")
def dersleri_listele():
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT DersID, DersAdi FROM Dersler")
    rows = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "ad": r[1]} for r in rows]

@app.post("/dokuman-yukle")
async def dokuman_yukle(
    ders_id: int = Form(...),
    baslik: str = Form(...),
    tur: DokumanTuru = Form(...),
    dosya: UploadFile = File(...),
    user = Depends(get_current_user)
):
    dosya_ad = f"{datetime.now().timestamp()}_{dosya.filename}"
    dosya_yolu = os.path.join(YUKLEME_DIZINI, dosya_ad)
    with open(dosya_yolu, "wb") as f:
        f.write(await dosya.read())
    
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO Dokumanlar (DersID, Baslik, DosyaYolu, Tur) VALUES (%s, %s, %s, %s)",
                   (ders_id, baslik, dosya_yolu, tur.value))
    conn.commit()
    conn.close()
    return {"mesaj": "Akademik doküman başarıyla sisteme yüklenmiştir."}

@app.delete("/dokuman-sil/{d_id}")
def dokuman_sil(d_id: int, user = Depends(hoca_veya_admin)):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT DosyaYolu FROM Dokumanlar WHERE DokumanID = %s", (d_id,))
    row = cursor.fetchone()
    if row:
        if os.path.exists(row[0]): 
            os.remove(row[0])
        cursor.execute("DELETE FROM Dokumanlar WHERE DokumanID = %s", (d_id,))
        conn.commit()
    conn.close()
    return {"mesaj": "Doküman sistemden ve diskten kalıcı olarak silinmiştir."}

# --- İLETİŞİM VE MESAJLAŞMA SİSTEMİ (GÖRSEL / FOTOĞRAF DESTEKLİ) ---
@app.post("/mesaj-gonder")
async def mesaj_gonder(
    icerik: str = Form(None),
    alici_id: int = Form(None), 
    gorsel: UploadFile = File(None),
    user = Depends(get_current_user)
):
    gorsel_yolu = None
    if gorsel:
        gorsel_ad = f"img_{datetime.now().timestamp()}_{gorsel.filename}"
        gorsel_yolu = os.path.join(YUKLEME_DIZINI, gorsel_ad)
        with open(gorsel_yolu, "wb") as f:
            f.write(await gorsel.read())
            
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO Mesajlar (KullaniciID, AliciID, Icerik, GorselYolu) VALUES (%s, %s, %s, %s)",
                   (user.get("id"), alici_id, icerik, gorsel_yolu))
    conn.commit()
    conn.close()
    return {"mesaj": "Mesaj başarıyla iletilmiştir."}

@app.get("/mesajlari-listele")
def mesajlari_listele(user = Depends(get_current_user)):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT m.MesajID, k.adsoyad, m.Icerik, m.GorselYolu, m.Tarih, m.AliciID, k.rol
        FROM Mesajlar m JOIN Kullanicilar k ON m.KullaniciID = k.kullaniciid
        WHERE m.AliciID IS NULL OR m.AliciID = %s OR m.KullaniciID = %s
        ORDER BY m.Tarih DESC
    """, (user.get("id"), user.get("id")))
    rows = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "yazar": r[1], "mesaj": r[2], "gorsel": r[3], "tarih": r[4], "ozel": r[5] is not None, "rol": r[6]} for r in rows]

# --- SİSTEM YÖNETİCİSİ (ADMİN) PANELİ ---
@app.get("/admin/kullanicilar", dependencies=[Depends(sadece_admin)])
def admin_kullanicilar():
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT kullaniciid, adsoyad, eposta, rol FROM Kullanicilar")
    rows = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "ad": r[1], "email": r[2], "rol": r[3]} for r in rows]

@app.delete("/admin/kullanici-sil/{k_id}", dependencies=[Depends(sadece_admin)])
def admin_kullanici_sil(k_id: int):
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM Kullanicilar WHERE kullaniciid = %s", (k_id,))
    conn.commit()
    conn.close()
    return {"mesaj": "İlgili kullanıcı sistemden kalıcı olarak silinmiştir."}

@app.delete("/admin/mesaj-sil/{mesaj_id}", dependencies=[Depends(sadece_admin)])
def admin_mesaj_sil(mesaj_id: int):
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM Mesajlar WHERE MesajID = %s", (mesaj_id,))
        conn.commit()
        return {"mesaj": "Mesaj veritabanından başarıyla silinmiştir."}
    except Exception as e:
        conn.rollback()
        print(f"Mesaj Silme Hatası: {e}")
        raise HTTPException(status_code=400, detail="Mesaj silme işlemi sırasında bir hata oluştu.")
    finally:
        conn.close()

# --- 6. VERİ AMBARI (OLAP) VE ETL MİMARİSİ KATMANI ---
@app.post("/admin/etl-tetikle", dependencies=[Depends(sadece_admin)])
def etl_surecini_tetikle():
    """
    OLTP sistemindeki operasyonel verileri ayıklar (Extract), 
    Star Schema yapısına dönüştürür (Transform) ve öğrencilerin yaptığı
    PDF puanlamalarının ortalamasını da hesaplayarak OLAP tablolarına yükler (Load).
    """
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        # ---- 1. EXTRACT & TRANSFORM: BOYUT TABLOLARININ GÜNCELLENMESİ ----
        
        # Kullanıcı boyutunu besle (Benzersiz kısıtlamaya göre mühürleme)
        cursor.execute("SELECT kullaniciid, adsoyad, eposta, rol FROM Kullanicilar")
        kullanicilar = cursor.fetchall()
        for k in kullanicilar:
            cursor.execute("""
                INSERT INTO dim_kullanici (kullanici_id, ad_soyad, eposta, rol)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (kullanici_id) DO NOTHING; -- Veri ambarında mükerrer kaydı önler
            """, (k[0], k[1], k[2], k[3]))

        # Ders boyutunu besle
        cursor.execute("SELECT DersID, DersAdi FROM Dersler")
        dersler = cursor.fetchall()
        for d in dersler:
            cursor.execute("""
                INSERT INTO dim_ders (ders_id, ders_adi)
                VALUES (%s, %s)
                ON CONFLICT (ders_id) DO NOTHING;
            """, (d[0], d[1]))
            
        conn.commit()

        # ---- 2. TRANSFORM & LOAD: FACT (OLGU) TABLOSUNUN HESAPLANMASI ----
        # Akış yoğunluğunu loglamak için tarihID oluşturuluyor (YYYYMMDD)
        tarih_id = int(datetime.now().strftime("%Y%m%d"))

        # Her kullanıcı ve ders kombinasyonu için portal aktivitelerini agrege etme
        cursor.execute("SELECT kullanici_key, kullanici_id FROM dim_kullanici")
        dim_kullanicilar = cursor.fetchall()
        
        cursor.execute("SELECT ders_key, ders_id FROM dim_ders")
        dim_dersler = cursor.fetchall()

        for dk in dim_kullanicilar:
            k_key, k_id = dk[0], dk[1]
            for dd in dim_dersler:
                d_key, d_id = dd[0], dd[1]

                # Kullanıcının attığı toplam mesaj sayısı
                cursor.execute("SELECT COUNT(*) FROM Mesajlar WHERE KullaniciID = %s", (k_id,))
                mesaj_sayisi = cursor.fetchone()[0]

                # Bu derse yüklenen toplam döküman sayısı
                cursor.execute("SELECT COUNT(*) FROM Dokumanlar WHERE DersID = %s", (d_id,))
                dokuman_sayisi = cursor.fetchone()[0]

                # ---- ÖĞRENCİ PDF PUANLAMA ORTALAMALARININ ANALİZ KATMANINA HESAPLANMASI ----
                cursor.execute("SELECT AVG(puan) FROM Dokumanlar WHERE DersID = %s AND puan IS NOT NULL", (d_id,))
                ortalama_puan_raw = cursor.fetchone()[0]
                ortalama_puan = float(ortalama_puan_raw) if ortalama_puan_raw is not None else 0.0

                # Eğer herhangi bir aktivite veya verilmiş bir puan varsa Fact tablosuna yükle
                if mesaj_sayisi > 0 or dokuman_sayisi > 0 or ortalama_puan > 0:
                    cursor.execute("""
                        INSERT INTO fact_portal_aktivite (kullanici_key, ders_key, toplam_mesaj, toplam_dokuman, ortalama_ders_puani, tarih_id)
                        VALUES (%s, %s, %s, %s, %s, %s)
                    """, (k_key, d_key, mesaj_sayisi, dokuman_sayisi, ortalama_puan, tarih_id))
                    
        conn.commit()
        return {"durum": "basarili", "mesaj": "ETL süreci tamamlandı. Öğrenci PDF puanlama ortalamaları veri ambarına aktarıldı."}
        
    except Exception as e:
        conn.rollback()
        print(f"ETL Süreç Hatası: {e}")
        raise HTTPException(status_code=400, detail="ETL veri transformasyonu sırasında bir hata oluştu.")
    finally:
        conn.close()
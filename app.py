import streamlit as st
import os
import io
import zipfile
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import base64

# --- Core Functions ---

def get_secret_key():
    """Retrieves the secret key from session state. Returns None if not set."""
    return st.session_state.get("secret_key")

def encrypt_data(data, key):
    """Encrypts data using AES-256-CFB."""
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(data) + encryptor.finalize()
    return iv + encrypted

def decrypt_data(data, key):
    """Decrypts data using AES-256-CFB."""
    iv = data[:16]
    encrypted_data = data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(encrypted_data) + decryptor.finalize()
    return decrypted

def zip_files(uploaded_files):
    """Zips a list of uploaded files in memory."""
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
        for uploaded_file in uploaded_files:
            # Reset pointer just in case
            uploaded_file.seek(0)
            zip_file.writestr(uploaded_file.name, uploaded_file.read())
    return zip_buffer.getvalue()

def extract_zip_and_display(zip_data):
    """Extracts a zip archive in memory and displays file previews and download buttons."""
    with zipfile.ZipFile(io.BytesIO(zip_data)) as z:
        for file_name in z.namelist():
            st.write(f"📄 {file_name}")
            file_data = z.read(file_name)
            if file_name.endswith(('.png', '.jpg', '.jpeg', '.gif')):
                st.image(file_data)
            elif file_name.endswith(('.mp4', '.webm', '.ogg')):
                st.video(file_data)
            elif file_name.endswith(('.mp3', '.wav', '.ogg')):
                st.audio(file_data)
            elif file_name.endswith('.pdf'):
                st.download_button(f"⬇️ تحميل {file_name}", file_data, file_name)
                st.write("📖 لا يمكن عرض PDF مباشرًا، يرجى التحميل.")
            elif file_name.endswith('.txt'):
                st.text(file_data.decode(errors='ignore'))
            else:
                st.download_button(f"⬇️ تحميل {file_name}", file_data, file_name)

st.set_page_config(page_title="تشفير وفك تشفير الملفات", layout="centered")

st.markdown(
    """
    <style>
    body, .css-18e3th9, .css-1d391kg {direction: RTL; text-align: right;}
    """,
    unsafe_allow_html=True
)

lang = st.sidebar.selectbox("🌐 اختر اللغة", ["العربية", "English"])

if lang == "العربية":
    t = {
        "title": "🔐 تطبيق تشفير وفك تشفير الملفات",
        "upload": "📂 الرجاء سحب وإفلات الملفات هنا:",
        "encrypt": "🔒 تشفير الملفات",
        "decrypt": "🔓 فك تشفير الملفات",
        "success_upload": "✅ تم تحميل الملفات بنجاح!",
        "success_encrypt": "✅ تم التشفير بنجاح!",
        "success_decrypt": "✅ تم فك التشفير بنجاح!",
        "error": "❌ خطأ: الملف غير صالح أو مشفر بمفتاح مختلف.",
        "download_encrypted": "⬇️ تحميل الملف المشفر",
        "download_decrypted_zip": "⬇️ تحميل كل الملفات (ZIP)",
        "set_key": "🔑 تعيين مفتاح التشفير",
        "key_input": "أدخل مفتاح التشفير (32 حرف):",
        "show_files": "📂 عرض الملفات المفكوكة",
    }
else:
    t = {
        "title": "🔐 File Encryption & Decryption App",
        "upload": "📂 Please drag and drop files here:",
        "encrypt": "🔒 Encrypt Files",
        "decrypt": "🔓 Decrypt Files",
        "success_upload": "✅ Files uploaded successfully!",
        "success_encrypt": "✅ Encryption successful!",
        "success_decrypt": "✅ Decryption successful!",
        "error": "❌ Error: Invalid file or wrong key.",
        "download_encrypted": "⬇️ Download Encrypted File",
        "download_decrypted_zip": "⬇️ Download All Files (ZIP)",
        "set_key": "🔑 Set Encryption Key",
        "key_input": "Enter encryption key (32 chars):",
        "show_files": "📂 Show Decrypted Files",
    }

st.title(t["title"])

with st.expander(t["set_key"]):
    key_input = st.text_input(t["key_input"], type="password")
    if len(key_input) == 32:
        st.session_state["secret_key"] = key_input.encode()
        st.success("✅ Key set successfully!")
    elif key_input:
        st.warning("⚠️ Key must be exactly 32 characters.")

uploaded_files = st.file_uploader(t["upload"], accept_multiple_files=True)

if uploaded_files:
    st.success(t["success_upload"])

    col1, col2 = st.columns(2)

    with col1:
        if st.button(t["encrypt"]):
            key = get_secret_key()
            if key:
                zipped_data = zip_files(uploaded_files)
                encrypted_data = encrypt_data(zipped_data, key)

                st.download_button(
                    label=t["download_encrypted"],
                    data=encrypted_data,
                    file_name="encrypted_files.bin",
                    mime="application/octet-stream"
                )
                st.success(t["success_encrypt"])
            else:
                st.error("🔑" + " " + t["key_input"])

    with col2:
        # Disable decrypt button if more than one file is uploaded.
        disable_decrypt = len(uploaded_files) != 1
        if st.button(t["decrypt"], disabled=disable_decrypt):
            key = get_secret_key()
            if key:
                encrypted_file = uploaded_files[0]
                encrypted_content = encrypted_file.read()

                try:
                    decrypted_data = decrypt_data(encrypted_content, key)
                    st.success(t["success_decrypt"])

                    st.download_button(
                        label=t["download_decrypted_zip"],
                        data=decrypted_data,
                        file_name="decrypted_files.zip",
                        mime="application/zip"
                    )

                    with st.expander(t["show_files"]):
                        extract_zip_and_display(decrypted_data)

                except Exception as e:
                    st.error(t["error"])
            else:
                st.error("🔑" + " " + t["key_input"])

# The code from this point downwards is being removed as it's based on flawed local path logic.
# The main file uploader at the top of the script will be the single point of interaction.

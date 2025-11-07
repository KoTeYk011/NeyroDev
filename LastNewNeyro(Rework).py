import json
import os
import numpy as np
import re
import math
from urllib.parse import urlparse
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog

# =============================
# === НАСТРОЙКИ ПО УМОЛЧАНИЮ ===
# =============================

DEFAULT_SUSPICIOUS_FILE = "suspicious_words.json"
DEFAULT_EXECUTABLE_FILE = "executable_weights.json"

# ===============================
# === 1. ФАЙЛЫ С ВЕСАМИ И СЛОВАМИ ===
# ===============================

def create_default_suspicious_file(path=DEFAULT_SUSPICIOUS_FILE):
    default = {
        "secure": 1.0, "login": 0.9, "verify": 0.8, "bank": 1.2,
        "account": 1.0, "update": 0.7, "confirm": 0.6, "paypal": 1.5
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(default, f, ensure_ascii=False, indent=2)
    return default

def load_suspicious_words(path):
    if not os.path.exists(path):
        return create_default_suspicious_file(path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            cleaned = {k.lower(): float(v) for k,v in data.items() if isinstance(k,str)}
            return cleaned
    except Exception as e:
        messagebox.showwarning("Warning", f"Не удалось загрузить {path}: {e}\nСоздан файл с примерами.")
        return create_default_suspicious_file(path)

def create_default_executable_file(path=DEFAULT_EXECUTABLE_FILE):
    default_weights = {
        "exe": 1.0, "bat": 0.8, "cmd": 0.8, "sh": 0.7, "scr": 0.9,
        "pif": 0.9, "jar": 1.0, "msi": 1.2, "com": 0.8, "vbs": 0.9
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(default_weights, f, ensure_ascii=False, indent=2)
    return default_weights

def load_executable_weights(path):
    if not os.path.exists(path):
        return create_default_executable_file(path)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def get_executable_weight(url, weights):
    url_lower = url.lower()
    for ext, w in weights.items():
        if url_lower.endswith(f".{ext}"):
            return float(w)
    return 0.0

# ===========================
# === 2. ИЗВЛЕЧЕНИЕ ПРИЗНАКОВ ===
# ===========================

def extract_features(url, suspicious_dict, exec_weights):
    parsed = urlparse(url)
    domain = parsed.netloc if parsed.netloc else parsed.path
    domain = domain.strip().lower().split(':')[0]

    # --- 1–4. Простые признаки ---
    length = len(domain)
    num_digits = sum(c.isdigit() for c in domain)
    num_hyphens = domain.count('-')
    num_dots = domain.count('.')

    # --- 5. Совпадения с опасными словами ---
    suspicious_score = sum(weight for word, weight in suspicious_dict.items() if word in domain)

    # --- 6. Энтропия ---
    def entropy(s):
        if len(s)==0: return 0.0
        prob = [s.count(c)/len(s) for c in dict.fromkeys(s)]
        return -sum(p*math.log(p,2) for p in prob)
    ent = entropy(domain)

    # --- 7. Смешение алфавитов ---
    visually_similar = {'а':'a','е':'e','о':'o','р':'p','с':'c','х':'x','у':'y','к':'k','в':'b','м':'m','т':'t','н':'h'}
    latin_letters = re.findall(r'[a-zA-Z]', domain)
    cyr_letters = re.findall(r'[а-яА-Я]', domain)
    digits = re.findall(r'[0-9]', domain)
    total_chars = len(latin_letters)+len(cyr_letters)+len(digits)
    mixed_susp = 0.0
    if total_chars>0:
        switches=0
        prev_type=None
        for ch in domain:
            if re.match(r'[а-яА-Я]', ch): t='cyr'
            elif re.match(r'[a-zA-Z]', ch): t='lat'
            elif re.match(r'[0-9]', ch): t='num'
            else: t='other'
            if prev_type and t!=prev_type: switches+=1
            prev_type=t
        similar_ratio = len([ch for ch in cyr_letters if ch in visually_similar])/len(cyr_letters) if cyr_letters else 0
        if switches>2 or similar_ratio>0.4: mixed_susp=0.6

    # --- 8–13. Новые признаки ---
    url_len = len(url)
    unicode_count = sum(ord(ch)>127 for ch in url)
    special_in_host = len(re.findall(r'[^a-zA-Z0-9\.\-]', domain))
    num_slashes = url.count('/')
    has_ip = 1 if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", domain) else 0
    is_https = 1 if parsed.scheme.lower()=="https" else 0

    # --- 14. Исполняемые файлы ---
    has_executable = get_executable_weight(url, exec_weights)

    return [
        length, num_digits, num_hyphens, num_dots,
        round(suspicious_score,3), round(ent,3), round(mixed_susp,3),
        url_len, unicode_count, special_in_host, num_slashes,
        has_ip, is_https, has_executable
    ]

# ==============================
# === 3. Генерация индивидов ===
# ==============================

def create_individual(n_features, hidden_layers, output_neurons):
    layers = [n_features]+hidden_layers+[output_neurons]
    weights=[]
    for i in range(len(layers)-1):
        w = np.random.uniform(-1,1,size=(layers[i],layers[i+1]))
        weights.append(w)
    return weights

# ==============================
# === 4. GUI ===
# ==============================

def process_input():
    url = url_entry.get().strip()
    try:
        pop_size = int(pop_entry.get().strip())
        if pop_size<=0: raise ValueError
    except ValueError:
        messagebox.showerror("Ошибка","Введите корректное число для размера популяции!")
        return
    if not url:
        messagebox.showerror("Ошибка","Введите ссылку!")
        return

    suspicious_dict = load_suspicious_words(suspicious_entry.get().strip() or DEFAULT_SUSPICIOUS_FILE)
    exec_weights = load_executable_weights(exec_entry.get().strip() or DEFAULT_EXECUTABLE_FILE)

    features = extract_features(url, suspicious_dict, exec_weights)
    n_features = len(features)
    population = [create_individual(n_features,[10,5],1) for _ in range(pop_size)]

    output_box.delete(1.0,tk.END)
    output_box.insert(tk.END,f"🔗 URL: {url}\n\n")
    output_box.insert(tk.END,f"📊 Извлечённые признаки ({len(features)}): {features}\n\n")

    output_box.insert(tk.END,"Описание признаков:\n"
                      "1. Длина домена\n2. Цифры\n3. Дефисы\n4. Точки\n5. Взвешенный подозрительный скор\n"
                      "6. Энтропия\n7. Смешение алфавитов\n8. Длина URL\n9. Unicode\n10. Спецсимволы\n11. Косые черты\n"
                      "12. IP (1/0)\n13. HTTPS/HTTP\n14. Исполняемый файл (вес)\n\n")

    suspicion_score = 1 if (features[4]>1.5 or features[6]>0.4 or features[5]>4.0) else 0
    output_box.insert(tk.END,"⚠️ ПОДОЗРИТЕЛЬНО\n" if suspicion_score else "✅ Безопасно\n")

    output_box.insert(tk.END,f"\n✅ Популяция создана: {len(population)} индивидов\n\n")
    for k, indiv in enumerate(population,start=1):
        output_box.insert(tk.END,f"Индивид {k}:\n")
        for i, layer in enumerate(indiv):
            output_box.insert(tk.END,f"  Слой {i+1}: {layer.shape}\n")
        output_box.insert(tk.END,"\n")

    status_text = "⚠️ Подозрительный сайт!" if features[6]>0.5 else "✅ Легитимный сайт."
    output_box.insert(tk.END,f"\nРезультат анализа: {status_text}\n")

def browse_file(entry):
    p = filedialog.askopenfilename(title="Выберите JSON файл", filetypes=[("JSON files","*.json"),("Все файлы","*.*")])
    if p: entry.delete(0,tk.END); entry.insert(0,p)

# ==============================
# === 5. Tkinter интерфейс ===
# ==============================

root = tk.Tk()
root.title("Генетический алгоритм — Инициализация популяции (URL признаки)")
root.geometry("880x820")
root.resizable(False,False)

ttk.Label(root,text="Этап 1: Инициализация популяции с признаками URL",font=("Arial",14,"bold")).pack(pady=10)

# URL
url_frame = ttk.Frame(root); url_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(url_frame,text="Введите ссылку:",font=("Arial",11)).pack(side=tk.LEFT,padx=5)
url_entry = ttk.Entry(url_frame,width=70); url_entry.pack(side=tk.LEFT,padx=5)

# Размер популяции
pop_frame = ttk.Frame(root); pop_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(pop_frame,text="Размер популяции:",font=("Arial",11)).pack(side=tk.LEFT,padx=5)
pop_entry = ttk.Entry(pop_frame,width=12); pop_entry.pack(side=tk.LEFT)

# JSON файл со словами
susp_frame = ttk.Frame(root); susp_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(susp_frame,text="Файл со словами (JSON):",font=("Arial",11)).pack(side=tk.LEFT,padx=5)
suspicious_entry = ttk.Entry(susp_frame,width=45); suspicious_entry.pack(side=tk.LEFT,padx=5)
suspicious_entry.insert(0,DEFAULT_SUSPICIOUS_FILE)
ttk.Button(susp_frame,text="Обзор...",command=lambda: browse_file(suspicious_entry)).pack(side=tk.LEFT,padx=5)

# JSON файл с весами исполняемых файлов
exec_frame = ttk.Frame(root); exec_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(exec_frame,text="Файл с весами исполняемых файлов (JSON):",font=("Arial",11)).pack(side=tk.LEFT,padx=5)
exec_entry = ttk.Entry(exec_frame,width=45); exec_entry.pack(side=tk.LEFT,padx=5)
exec_entry.insert(0,DEFAULT_EXECUTABLE_FILE)
ttk.Button(exec_frame,text="Обзор...",command=lambda: browse_file(exec_entry)).pack(side=tk.LEFT,padx=5)

# Кнопка запуска
ttk.Button(root,text="Создать популяцию",command=process_input).pack(pady=12)

# Вывод результатов
output_box = scrolledtext.ScrolledText(root,width=100,height=35,font=("Consolas",10))
output_box.pack(padx=10,pady=10)

root.mainloop()

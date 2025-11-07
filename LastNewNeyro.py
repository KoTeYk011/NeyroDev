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

# Файл, в котором хранятся "опасные" слова с их весами
DEFAULT_SUSPICIOUS_FILE = "suspicious_words.json"


# ===========================================================
# === 1. УТИЛИТЫ ДЛЯ РАБОТЫ С ФАЙЛОМ suspicious_words.json ===
# ===========================================================

def create_default_suspicious_file(path=DEFAULT_SUSPICIOUS_FILE):
    """
    Создаёт примерный JSON-файл со "словами фишинга" и их весами.
    Вызывается, если файл отсутствует.
    """
    default = {
        "secure": 1.0,
        "login": 0.9,
        "verify": 0.8,
        "bank": 1.2,
        "account": 1.0,
        "update": 0.7,
        "confirm": 0.6,
        "paypal": 1.5
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(default, f, ensure_ascii=False, indent=2)
    return default


def load_suspicious_words(path=DEFAULT_SUSPICIOUS_FILE):
    """
    Загружает JSON-файл со словами и весами.
    Если файл не найден или повреждён — создаёт новый со значениями по умолчанию.
    """
    if not os.path.exists(path):
        return create_default_suspicious_file(path)

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("Файл должен содержать объект (словарь).")

            cleaned = {}
            for k, v in data.items():
                if isinstance(k, str):
                    try:
                        cleaned[k.lower()] = float(v)
                    except Exception:
                        cleaned[k.lower()] = 1.0
            return cleaned

    except Exception as e:
        messagebox.showwarning("Warning", f"Не удалось загрузить {path}: {e}\nСоздан файл с примерами.")
        return create_default_suspicious_file(path)


# =======================================
# === 2. ИЗВЛЕЧЕНИЕ ПРИЗНАКОВ ИЗ URL ===
# =======================================

def extract_features(url, suspicious_dict):
    """
    Извлекает 14 признаков из URL для анализа или обучения нейронной сети.

    Возвращаемый список:
    [
        1. длина_домена,
        2. кол_цифр,
        3. кол_дефисов,
        4. кол_точек,
        5. подозрительный_вес_слов,
        6. энтропия,
        7. подозрительность_смешения_алфавитов,
        8. длина_URL,
        9. количество_unicode,
        10. спецсимволы_в_хосте,
        11. кол_косых_черточек,
        12. содержит_IP,
        13. HTTPS_или_HTTP,
        14. содержит_исполняемый_файл
    ]
    """
    parsed = urlparse(url)
    domain = parsed.netloc if parsed.netloc else parsed.path
    domain = domain.strip().lower().split(':')[0]

    # --- 1–4. Простые признаки ---
    length = len(domain)
    num_digits = sum(c.isdigit() for c in domain)
    num_hyphens = domain.count('-')
    num_dots = domain.count('.')

    # --- 5. Совпадения с "опасными" словами ---
    suspicious_score = 0.0
    for word, weight in suspicious_dict.items():
        if word and word in domain:
            suspicious_score += float(weight)

    # --- 6. Энтропия строки (измеряет случайность символов) ---
    def calculate_entropy(s):
        if len(s) == 0:
            return 0.0
        prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(s)]
        return -sum([p * math.log(p, 2) for p in prob])

    entropy = calculate_entropy(domain)

    # --- 7. Подозрительность смешения алфавитов (латиница + кириллица + цифры) ---
    visually_similar = {'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
                        'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k',
                        'в': 'b', 'м': 'm', 'т': 't', 'н': 'h'}
    leet_digits = {'0': 'o', '1': 'l', '2': 'z', '3': 'e', '4': 'a',
                   '5': 's', '6': None, '7': 't', '8': 'b', '9': 'g'}

    latin_letters = re.findall(r'[a-zA-Z]', domain)
    cyrillic_letters = re.findall(r'[а-яА-Я]', domain)
    digits = re.findall(r'[0-9]', domain)
    total_chars = len(latin_letters) + len(cyrillic_letters) + len(digits)

    mixed_alphabet_suspicion = 0.0

    if total_chars > 0:
        switches = 0
        prev_type = None
        for ch in domain:
            if re.match(r'[а-яА-Я]', ch):
                ch_type = 'cyr'
            elif re.match(r'[a-zA-Z]', ch):
                ch_type = 'lat'
            elif re.match(r'[0-9]', ch):
                ch_type = 'num'
            else:
                ch_type = 'other'

            if prev_type and ch_type != prev_type:
                switches += 1
            prev_type = ch_type

        similar_ratio = len([ch for ch in cyrillic_letters if ch in visually_similar]) / len(cyrillic_letters) if cyrillic_letters else 0
        if switches > 2 or similar_ratio > 0.4:
            mixed_alphabet_suspicion = 0.6

    # --- 8–14. Новые признаки ---
    url_length = len(url)
    unicode_count = sum(ord(ch) > 127 for ch in url)
    special_in_host = len(re.findall(r'[^a-zA-Z0-9\.\-]', domain))
    num_slashes = url.count('/')
    has_ip = 1 if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", domain) else 0
    is_https = 1 if parsed.scheme.lower() == "https" else 0
    has_executable = 1 if re.search(r"\.(exe|bat|cmd|sh|scr|pif|jar|msi|com|vbs)$", url.lower()) else 0

    return [
        length,
        num_digits,
        num_hyphens,
        num_dots,
        round(suspicious_score, 3),
        round(entropy, 3),
        round(mixed_alphabet_suspicion, 3),
        url_length,
        unicode_count,
        special_in_host,
        num_slashes,
        has_ip,
        is_https,
        has_executable
    ]


# ==================================================
# === 3. ГЕНЕРАЦИЯ ИНДИВИДОВ (НЕЙРОННЫЕ ВЕСА) ===
# ==================================================

def create_individual(n_features, hidden_layers, output_neurons):
    """
    Создаёт "индивида" — набор случайных весов для нейронной сети.
    Используется для инициализации популяции.
    """
    layers = [n_features] + hidden_layers + [output_neurons]
    weights = []
    for i in range(len(layers) - 1):
        w = np.random.uniform(-1, 1, size=(layers[i], layers[i + 1]))
        weights.append(w)
    return weights


# ===============================================
# === 4. ГРАФИЧЕСКИЙ ИНТЕРФЕЙС (TKINTER) ===
# ===============================================

def process_input():
    """Основная логика обработки URL из интерфейса."""
    url = url_entry.get().strip()
    try:
        population_size = int(pop_entry.get().strip())
        if population_size <= 0:
            raise ValueError
    except ValueError:
        messagebox.showerror("Ошибка", "Введите корректное целое число для размера популяции!")
        return

    if not url:
        messagebox.showerror("Ошибка", "Введите ссылку!")
        return

    suspicious_path = suspicious_entry.get().strip() or DEFAULT_SUSPICIOUS_FILE
    suspicious_dict = load_suspicious_words(suspicious_path)

    # Извлечение признаков
    features = extract_features(url, suspicious_dict)
    n_features = len(features)

    # Создание популяции
    hidden_layers = [10, 5]
    output_neurons = 1
    population = [create_individual(n_features, hidden_layers, output_neurons)
                  for _ in range(population_size)]

    # --- Вывод информации в GUI ---
    output_box.delete(1.0, tk.END)
    output_box.insert(tk.END, f"🔗 URL: {url}\n\n")
    output_box.insert(tk.END, f"📊 Извлечённые признаки ({len(features)}): {features}\n\n")

    output_box.insert(tk.END, "Описание признаков:\n")
    output_box.insert(tk.END,
                      "1. Длина домена\n"
                      "2. Количество цифр\n"
                      "3. Количество дефисов\n"
                      "4. Количество точек\n"
                      "5. Взвешенный подозрительный скор\n"
                      "6. Энтропия символов\n"
                      "7. Подозрительность смешения алфавитов\n"
                      "8. Длина всего URL\n"
                      "9. Количество Unicode символов\n"
                      "10. Количество специальных символов в домене\n"
                      "11. Количество косых черт (‘/’)\n"
                      "12. Содержит IP-адрес (1/0)\n"
                      "13. HTTPS (1) или HTTP (0)\n"
                      "14. Содержит исполняемый файл (.exe, .bat и т.п.)\n\n")

    # Простая эвристика для оценки подозрительности
    suspicion_score = 1 if (features[4] > 1.5 or features[6] > 0.4 or features[5] > 4.0) else 0
    if suspicion_score:
        output_box.insert(tk.END, "⚠️ Сайт выглядит ПОДОЗРИТЕЛЬНО!\n", "warning")
    else:
        output_box.insert(tk.END, "✅ Сайт выглядит безопасно.\n", "safe")

    output_box.insert(tk.END, f"\n✅ Популяция создана! Количество индивидов: {len(population)}\n\n")

    for k, indiv in enumerate(population, start=1):
        output_box.insert(tk.END, f"Индивид {k}:\n")
        for i, layer in enumerate(indiv):
            output_box.insert(tk.END, f"  Слой {i + 1}: {layer.shape}\n")
        output_box.insert(tk.END, "\n")

    is_phishing = features[6] > 0.5
    status_text = "⚠️ Подозрительный сайт!" if is_phishing else "✅ Сайт выглядит легитимным."
    output_box.insert(tk.END, f"\nРезультат анализа: {status_text}\n")


def browse_suspicious_file():
    """Выбор JSON-файла с подозрительными словами."""
    p = filedialog.askopenfilename(title="Выберите JSON файл со словами",
                                   filetypes=[("JSON files", "*.json"), ("All files", "*.*")])
    if p:
        suspicious_entry.delete(0, tk.END)
        suspicious_entry.insert(0, p)


# ===============================================
# === 5. СОЗДАНИЕ И ЗАПУСК TKINTER ИНТЕРФЕЙСА ===
# ===============================================

root = tk.Tk()
root.title("Генетический алгоритм — Инициализация популяции (взвешенные подозрительные слова)")
root.geometry("840x780")
root.resizable(False, False)

title_label = ttk.Label(root, text="Этап 1: Инициализация популяции (с признаками URL)", font=("Arial", 14, "bold"))
title_label.pack(pady=10)

# --- Ввод URL ---
url_frame = ttk.Frame(root)
url_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(url_frame, text="Введите ссылку:", font=("Arial", 11)).pack(side=tk.LEFT, padx=5)
url_entry = ttk.Entry(url_frame, width=70)
url_entry.pack(side=tk.LEFT, padx=5)

# --- Ввод размера популяции ---
pop_frame = ttk.Frame(root)
pop_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(pop_frame, text="Размер популяции:", font=("Arial", 11)).pack(side=tk.LEFT, padx=5)
pop_entry = ttk.Entry(pop_frame, width=12)
pop_entry.pack(side=tk.LEFT)

# --- Путь к JSON файлу ---
susp_frame = ttk.Frame(root)
susp_frame.pack(pady=6, fill="x", padx=10)
ttk.Label(susp_frame, text="Файл со словами и весами (JSON):", font=("Arial", 11)).pack(side=tk.LEFT, padx=5)
suspicious_entry = ttk.Entry(susp_frame, width=45)
suspicious_entry.pack(side=tk.LEFT, padx=5)
suspicious_entry.insert(0, DEFAULT_SUSPICIOUS_FILE)
ttk.Button(susp_frame, text="Обзор...", command=browse_suspicious_file).pack(side=tk.LEFT, padx=5)

# --- Кнопка запуска ---
btn = ttk.Button(root, text="Создать популяцию", command=process_input)
btn.pack(pady=12)

# --- Вывод результатов ---
output_box = scrolledtext.ScrolledText(root, width=100, height=30, font=("Consolas", 10))
output_box.pack(padx=10, pady=10)

# --- Запуск приложения ---
root.mainloop()

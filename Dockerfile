FROM python:3.12-slim

# непривилегированный пользователь — стенд намеренно уязвим (SSTI=RCE),
# поэтому процесс не должен иметь лишних прав
RUN useradd -m -u 10001 ctf
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
RUN chown -R ctf:ctf /app          # чтобы юзер ctf мог писать ctf.db / chal_files

USER ctf
EXPOSE 5000

# 1 воркер: sqlite + общий стейт скорборда. Для класса этого достаточно.
# $PORT подставляют хостинги (Render и т.п.); локально дефолт 5000.
ENV PORT=5000
CMD ["sh", "-c", "gunicorn app:app --bind 0.0.0.0:${PORT} --workers 1 --threads 8 --timeout 60"]

FROM python:3.11-slim
RUN apt-get update && apt-get install -y iptables && rm -rf /var/lib/apt/lists/*
COPY agent.py /agent.py
EXPOSE 8765
CMD ["python3", "/agent.py"]

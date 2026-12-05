FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY include include
COPY src src
RUN g++ -std=c++17 -O2 -pthread -I include \
    src/main_mt.cpp src/pcap_reader.cpp src/pcap_writer.cpp \
    src/packet_parser.cpp src/sni_extractor.cpp -o dpi_mt

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-flask gunicorn libstdc++6 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/dpi_mt /app/dpi_mt
COPY web/app.py /app/app.py
ENV PORT=8000
CMD ["sh", "-c", "gunicorn --timeout 60 -w 2 -b 0.0.0.0:${PORT} app:app"]

# 5G PCAP Insight — educational analyzer

The program creates a self-contained HTML report similar to the ten-section explanation of a 5G PDF upload experiment. It is **not** hard-coded to the provided capture, device IP addresses, packet numbers, or PDF name.

## Option A — Python only (offline)

Python 3.10+ is required; Python 3.12 recommended. No external Python packages or Wireshark installation are needed for this option.

```bash
python pcap_analyzer.py pdf_sctp.pcap -o pcap_report.html --json pcap_evidence.json
```

Open `pcap_report.html` in a browser. Print or choose Save as PDF if needed.
Use `--utc-offset 0` for UTC; the default is India's +5.5.

## Option B — Run locally using Streamlit

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

Select a .pcap/.pcapng file, click Analyze capture, and download the HTML or JSON.

## Option C — GitHub / Streamlit Community Cloud

1. Extract the ZIP. Create a GitHub repository with `app.py`, `pcap_analyzer.py`, `requirements.txt` and optionally this README at the repository root.
2. Commit to your repository's default branch (often main).
3. Open Streamlit Community Cloud, choose New app, select your repository and the correct branch, set the main file path to `app.py`.
4. Select Python 3.12 in advanced settings if available. Deploy.
5. Upload an authorized capture through the app. Do not commit the capture, JSON or generated report to a public repo: they may reveal private addresses and metadata.

## Report contents

- Capture metadata, protocol distribution, interface observations
- Evidence-driven network topology with source/destination IPs, gNB, AMF, SMF, UPF
- Ten teaching steps with layman's explanations and packet references
- SCTP DATA PPID 60 / NGAP procedure-code recognition, PFCP message types, GTP-U encapsulation and TEIDs
- HTTP/2 preface and selected 5G service markers
- TCP sequence-based reassembly and HTTP/1.x Content-Length multipart PDF verification
- PDF size, header and EOF markers, SHA-256 matching of tunnel/plain observations, detected success response
- Estimated file transfer rate (signature-to-EOF envelope, not NR-Uu capacity)
- SQL/MongoDB/Docker evidence and Wireshark display filters
- Explicit caveats on inferred topology and absent NR-Uu measurements

## Tested capture

The supplied `pdf_sctp.pcap` (not bundled) produced 40,006 records, 69.22 seconds, 129 outer SCTP records, 2,404 GTP-U records, 160 PFCP records, and a single grouped 136,128-byte PDF upload with matching SHA-256 across tunneled/plain paths. The reassembled response reported success and the same file size.

## Limits

Designed for teaching and inspection of cleartext IPv4 captures, particularly Ethernet, Linux SLL/SLL2, raw IP and basic loopback. Reads classic PCAP and PCAPNG enhanced/legacy/simple packet blocks. IPv6 frames are counted but not dissected in the report. No TLS/QUIC decryption, IP-fragment reassembly, full ASN.1/NAS decoding, SCTP fragmented-message reassembly, chunked HTTP, or raw NR-Uu radio analysis. Service identification by port is heuristic, exact physical topology is not verified. Packet counts may contain repeated observations across interfaces. Packet filters can be checked in Wireshark; use Decode As for nonstandard HTTP ports.

For memory safety the standard parser caps stored TCP payload at 16 MiB per directional stream (including repeated records) and 128 MiB in aggregate. Such omitted flows and capture truncation are disclosed. The server reply is evidence of application-reported success, not independent filesystem access. The HTML output contains metadata, not extracted PDF bytes.

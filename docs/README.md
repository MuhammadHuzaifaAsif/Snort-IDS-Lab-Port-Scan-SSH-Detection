 Project 1: Snort IDS – Detecting Port Scans and SSH Attempts

Objective
Simulate and detect malicious network activity using Snort IDS in a lab environment.

Setup
- Snort installed on Ubuntu VM (Attacking VM)
- Custom rules in `local.rules`
- Target VM IP: 192.168.85.126
- Attacking VM IP: 192.168.85.129
- Network interface used by Snort: ens33

Rules Implemented

1. TCP SYN scan detection
```text
alert tcp any any -> $HOME_NET any (msg:"[SNORT-PROJ] Possible TCP SYN scan"; flags:S; detection_filter: track by_src, count 20, seconds 2; classtype:attempted-recon; sid:1000001; rev:1;)

2. ICMP ping sweep detection
alert icmp any any -> $HOME_NET any (msg:"[SNORT-PROJ] ICMP ping sweep"; itype:8; detection_filter: track by_src, count 10, seconds 2; classtype:attempted-recon; sid:1000002; rev:1;)

3. SSH connection attempt detection
alert tcp any any -> $HOME_NET 22 (msg:"[SNORT-PROJ] SSH connection attempt"; flow:to_server,established; classtype:attempted-admin; sid:1000003; rev:1;)

Commands Run

Start Snort (console alerts):
sudo snort -c /etc/snort/snort.conf -i ens33 -A console

TCP SYN scan (attacking VM):
sudo nmap -sS -Pn -p 1-1000 192.168.85.126

ICMP ping sweep:
ping -c 4 192.168.85.126

SSH connection attempt:
ssh testuser@192.168.85.126

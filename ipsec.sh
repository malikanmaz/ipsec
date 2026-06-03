#!/bin/bash
# ==============================================================================
# FortiGate <-> Ubuntu StrongSwan IPsec VPN Kurulum Scripti
# Ubuntu 20.04 / 22.04 / 24.04
# ==============================================================================

set -e

# --- Renkler ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log()  { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[x]${NC} $1"; exit 1; }

# ==============================================================================
# DEĞİŞKENLER — Gerekirse buradan düzenle
# ==============================================================================
PSK="PSK-BELIRLE"
LOCAL_SUBNET="192.168.178.0/24"       # Evdeki LAN bloğu
VPN_ALL_SUBNET="0.0.0.0/0"            # İnternet trafiği için
SERVER_IP=$(curl -s https://api.ipify.org || hostname -I | awk '{print $1}')
IPSEC_CONF="/etc/ipsec.conf"
IPSEC_SECRETS="/etc/ipsec.secrets"

# Dışarıya çıkış için kullanılacak ağ arayüzü (internete bakan)
OUTBOUND_IFACE=$(ip route | grep '^default' | awk '{print $5}' | head -1)

# ==============================================================================
echo ""
echo "======================================================"
echo "  FortiGate IPsec VPN Kurulum Scripti"
echo "======================================================"
echo "  Sunucu IP    : $SERVER_IP"
echo "  Dış Arayüz   : $OUTBOUND_IFACE"
echo "  LAN Subnet   : $LOCAL_SUBNET"
echo "======================================================"
echo ""
# ==============================================================================

[ "$EUID" -ne 0 ] && err "Bu script root olarak çalıştırılmalı: sudo bash $0"
[ -z "$OUTBOUND_IFACE" ] && err "Dış ağ arayüzü tespit edilemedi."

# ==============================================================================
# 1. PAKET KURULUMU
# ==============================================================================
log "Paketler güncelleniyor ve strongSwan kuruluyor..."
apt-get update -qq
apt-get install -y strongswan strongswan-pki libcharon-extra-plugins \
                   libstrongswan-extra-plugins iptables-persistent

# ==============================================================================
# 2. SYSCTL — IP Forwarding & Reverse Path Filter
# ==============================================================================
log "sysctl ayarları yapılandırılıyor..."

cat > /etc/sysctl.d/99-ipsec-vpn.conf << EOF
# IP Forwarding — VPN trafiğini yönlendirebilmek için zorunlu
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1

# Reverse path filter — IPsec tünellerinde asimetrik routing olabilir, kapatıyoruz
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.${OUTBOUND_IFACE}.rp_filter = 0

# ICMP redirect — tünel ortamlarında sorun çıkarır, kapatıyoruz
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.${OUTBOUND_IFACE}.send_redirects = 0

# SYN cookie — SYN flood koruması
net.ipv4.tcp_syncookies = 1
EOF

sysctl --system -q
log "sysctl ayarları uygulandı."

# ==============================================================================
# 3. IPSEC.CONF
# ==============================================================================
log "ipsec.conf yazılıyor..."

# Mevcut konfig varsa yedekle
[ -f "$IPSEC_CONF" ] && cp "$IPSEC_CONF" "${IPSEC_CONF}.bak.$(date +%s)"

cat > "$IPSEC_CONF" << EOF
# ==============================================================
# /etc/ipsec.conf — StrongSwan IPsec konfigürasyonu
# FortiGate <-> Ubuntu IKEv2 Site-to-Site + Road Warrior
# ==============================================================

config setup
    charondebug = "ike 1, knl 1, cfg 1, net 1, esp 1, dmn 1, mgr 1"
    uniqueids = yes

conn fortigate-vpn
    type          = tunnel
    auto          = add
    keyexchange   = ikev2
    authby        = secret

    # --- Sunucu (sol) tarafı ---
    left          = $SERVER_IP
    leftsubnet    = 0.0.0.0/0
    leftfirewall  = yes

    # --- FortiGate (sağ) tarafı — herhangi bir IP'den bağlansın ---
    right         = %any
    rightsubnet   = $LOCAL_SUBNET

    # --- Şifreleme ---
    ike           = aes256-sha256-modp2048!
    esp           = aes256-sha256-modp2048!

    # --- Süre ve DPD ---
    ikelifetime   = 28800s
    lifetime      = 3600s
    margintime    = 540s
    keyingtries   = %forever
    aggressive    = no

    dpddelay      = 20s
    dpdtimeout    = 120s
    dpdaction     = restart
EOF

log "ipsec.conf tamamlandı."

# ==============================================================================
# 4. IPSEC.SECRETS — PSK
# ==============================================================================
log "ipsec.secrets yazılıyor..."

[ -f "$IPSEC_SECRETS" ] && cp "$IPSEC_SECRETS" "${IPSEC_SECRETS}.bak.$(date +%s)"

cat > "$IPSEC_SECRETS" << EOF
# /etc/ipsec.secrets
# Tüm kaynaklardan gelen bağlantılar için PSK
%any %any : PSK "$PSK"
EOF

chmod 600 "$IPSEC_SECRETS"
log "ipsec.secrets tamamlandı (chmod 600)."

# ==============================================================================
# 5. IPTABLES — NAT + FORWARD kuralları
# ==============================================================================
log "iptables kuralları yazılıyor..."

# Mevcut kuralları temizle (sadece ilgili zincirler)
iptables -t nat -F
iptables -F FORWARD

# --- FORWARD zinciri: tünelden gelen trafiğe izin ver ---
# İnternet'e çıkacak trafik (FortiGate LAN -> internet)
iptables -A FORWARD -i "$OUTBOUND_IFACE" -o "$OUTBOUND_IFACE" -m state \
         --state RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -s "$LOCAL_SUBNET" -j ACCEPT

# Genel established/related
iptables -A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT

# --- MASQUERADE: tünelden gelen trafik dışarıya çıkarken sunucu IP'si ile çıksın ---
iptables -t nat -A POSTROUTING -s "$LOCAL_SUBNET" \
         -o "$OUTBOUND_IFACE" -j MASQUERADE

# --- IPsec portlarına izin ver ---
iptables -A INPUT -p udp --dport 500  -j ACCEPT
iptables -A INPUT -p udp --dport 4500 -j ACCEPT
iptables -A INPUT -p esp -j ACCEPT
iptables -A INPUT -p ah  -j ACCEPT

# --- Kuralları kaydet (iptables-persistent) ---
netfilter-persistent save
log "iptables kuralları kaydedildi."

# ==============================================================================
# 6. STRONGSWAN SERVİSİ
# ==============================================================================
log "StrongSwan servisi yeniden başlatılıyor..."
systemctl enable strongswan-starter 2>/dev/null || systemctl enable strongswan 2>/dev/null || true
systemctl restart strongswan-starter 2>/dev/null || systemctl restart strongswan 2>/dev/null

sleep 2

# ==============================================================================
# 7. DURUM KONTROLÜ
# ==============================================================================
echo ""
log "Kurulum tamamlandı. Durum kontrol ediliyor..."
echo ""

if ipsec status 2>/dev/null | grep -q "fortigate-vpn"; then
    echo -e "${GREEN}[✓] IPsec tunnel aktif!${NC}"
    ipsec status
else
    warn "Tünel henüz kurulmamış olabilir — FortiGate tarafının bağlanması bekleniyor."
    warn "Bağlantı geldikten sonra kontrol: ipsec statusall"
fi

# ==============================================================================
# 8. ÖZET
# ==============================================================================
echo ""
echo "======================================================"
echo "  KURULUM ÖZETİ"
echo "======================================================"
echo "  Sunucu IP        : $SERVER_IP"
echo "  PSK              : $PSK"
echo "  LAN Subnet       : $LOCAL_SUBNET"
echo "  Dış Arayüz       : $OUTBOUND_IFACE"
echo "  IKE Versiyonu    : IKEv2"
echo "  Şifreleme        : AES-256 / SHA-256 / modp2048"
echo ""
echo "  FortiGate Phase1 ayarları:"
echo "    remote-gw      : $SERVER_IP"
echo "    ike            : aes256-sha256-modp2048"
echo "    keylife        : 28800"
echo ""
echo "  FortiGate Phase2 ayarları:"
echo "    esp            : aes256-sha256"
echo "    src-subnet     : <evdeki PC'nin IP'si>/32"
echo "    dst-subnet     : boş (0.0.0.0/0)"
echo ""
echo "  UNUTMA: FortiGate firewall policy'de"
echo "  Hetzner'e giden kuralda 'nat enable' olmalı!"
echo "======================================================"
echo ""
echo "  Faydalı komutlar:"
echo "    ipsec statusall          — tünel durumu"
echo "    ipsec restart            — servisi yeniden başlat"
echo "    journalctl -u strongswan -f  — canlı log"
echo "    ip xfrm policy           — kernel IPsec policy"
echo "    ip xfrm state            — aktif SA'lar"
echo "======================================================"
"""
AegisPay - Configuration Module
Central toggle for VULNERABLE (v1) vs PROTECTED (v2) demo modes.
"""
import os

class Config:
    # Flask
    SECRET_KEY = os.environ.get('SECRET_KEY', 'aegispay-demo-secret-change-in-prod')
    SQLALCHEMY_DATABASE_URI = 'sqlite:///aegispay.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # PROTECTION_MODE: the master switch for the demo.
    #   'off' = AegisPay v1 (vulnerable, no detection engine)
    #   'on'  = AegisPay v2 (protected, full detection engine)
    PROTECTION_MODE = os.environ.get('PROTECTION_MODE', 'on').lower()

    # Detection thresholds
    TRUST_SCORE_BLOCK = 30      # Below this -> block all transactions
    TRUST_SCORE_WARN = 70       # Below this -> require step-up auth
    DETECTION_INTERVAL = 5      # Seconds between detection cycles

    # DNS over HTTPS endpoint for ground-truth resolution
    DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query'

    # Critical domains the app verifies for spoofing.
    # Uses real domains that have stable, non-GeoDNS IPs.
    # Avoided: google.com, cloudflare.com (GeoDNS — different resolvers return different valid IPs, causing false positives)
    CRITICAL_DOMAINS = ['dns.google', 'one.one.one.one']

    # Known-good network fingerprints (in production this would be a backend service)
    TRUSTED_NETWORKS_FILE = 'trusted_networks.json'

    @staticmethod
    def is_protected():
        return Config.PROTECTION_MODE == 'on'

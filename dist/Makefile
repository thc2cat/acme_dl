# Liste des certificats
CERTS := $(shell hostname -f)

# Chemins
CLIENT_PATH := ./acme_dl_client
LIVE_PATH := /etc/letsencrypt/live
COMMANDS := systemctl restart httpd
# COMMANDS := echo "Restart ssl service"

.PHONY: all
all: $(foreach cert,$(CERTS),update-$(cert))

# La règle utilise le timestamp de fullchain.pem pour détecter le changement
update-%:
	@CERT_FILE=$(LIVE_PATH)/$*/fullchain.pem; \
        BEFORE=$$(stat -c %Y $$CERT_FILE 2>/dev/null || echo 0); \
        $(CLIENT_PATH) $*; \
        AFTER=$$(stat -c %Y $$CERT_FILE 2>/dev/null || echo 0); \
        if [ $$AFTER -gt $$BEFORE ]; then \
                echo "Changement détecté pour $* (nouveau certificat)."; \
                $(COMMANDS); \
        fi


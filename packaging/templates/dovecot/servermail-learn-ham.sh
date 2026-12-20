#!/bin/sh
# ServerMail — Entrenamiento automático de Ham (falso positivo) hacia Rspamd desde Dovecot imapsieve
exec /usr/bin/rspamc learn_ham >/dev/null 2>&1

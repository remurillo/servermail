#!/bin/sh
# ServerMail — Entrenamiento automático de Spam hacia Rspamd desde Dovecot imapsieve
exec /usr/bin/rspamc learn_spam >/dev/null 2>&1

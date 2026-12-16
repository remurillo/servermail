require ["fileinto", "mailbox", "envelope", "subaddress", "imap4flags"];

# ServerMail: guardar automáticamente en Enviados los correos enviados desde
# SMTP/PHP/sistemas externos cuando el buzón tiene activado auto_save_sent.
# Se marca como leído (\Seen) y se detiene el procesamiento para no disparar
# respuestas automáticas de vacaciones ni filtros personales.
if envelope :detail :is "to" "servermail-sent" {
    fileinto :create :flags "\\Seen" "Sent";
    stop;
}

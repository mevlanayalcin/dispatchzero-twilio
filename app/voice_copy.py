"""Short, deterministic prompts for keypad actions and provider interruptions."""
from __future__ import annotations

MESSAGES = {
    "en-US": {
        "sms_disabled": "SMS is disabled for this demo. Press one to hear the ticket summary.",
        "greeting": "English selected. What would you like to check?",
        "empty": "No simulated ticket is linked to this call yet. What street or sector are you calling about?",
        "status": "Simulated ticket {ticket} in {sector} is {state}. {unit}",
        "assigned": "Assigned unit: {unit}.",
        "limit": "This demo call has reached its turn limit. Please reconnect to start over.",
        "consent": "SMS receipt opt-in recorded for this call only. Ask me for a receipt when ready.",
        "no_sms": "Live SMS requires a verified US or Canadian number. Simulator receipts stay in the demo.",
        "no_supervisor": "No live supervisor is available in this demo. Call 911 for real emergencies.",
        "transfer": "Connecting you to a demonstration supervisor. Please hold.",
        "retry": "This demo cannot send real crews. For real emergencies, call 911. Otherwise, what street or sector?",
        "offline": "DispatchZero demonstration AI is temporarily unavailable. For a real emergency, hang up and dial 911.",
    },
    "es-US": {
        "sms_disabled": "Los SMS están desactivados en esta demostración. Pulse uno para escuchar el resumen.",
        "greeting": "Ahora hablamos en español. ¿Qué necesita consultar?",
        "empty": "Todavía no hay un reporte de prueba. ¿En qué calle o sector está?",
        "status": "Reporte de prueba {ticket}, sector {sector}. Estado: {state}. {unit}",
        "assigned": "Unidad asignada: {unit}.",
        "limit": "Se alcanzó el límite de la demostración. Vuelva a llamar para empezar.",
        "consent": "Autorizó mensajes de texto solo para esta llamada. Puede pedirme el comprobante.",
        "no_sms": "Los mensajes requieren un número verificado de Estados Unidos o Canadá. En el simulador, el envío es ficticio.",
        "no_supervisor": "No hay un supervisor disponible en esta demostración. En una emergencia real, llame al 911.",
        "transfer": "Le comunico con el supervisor de la demostración. Espere un momento.",
        "retry": "Esta demostración no envía equipos reales. En una emergencia real, llame al 911. ¿En qué calle o sector está?",
        "offline": "El asistente de prueba no está disponible. En una emergencia real, cuelgue y llame al 911.",
    },
    "tr-TR": {
        "sms_disabled": "Bu demoda SMS kapalı. Kayıt özetini dinlemek için bire basın.",
        "greeting": "Türkçeye geçtik. Neyi öğrenmek istersiniz?",
        "empty": "Bu aramaya bağlı örnek bir kayıt yok. Hangi sokak veya bölge için arıyorsunuz?",
        "status": "{sector} bölgesindeki {ticket} numaralı örnek kayıt için durum: {state}. {unit}",
        "assigned": "Atanan ekip: {unit}.",
        "limit": "Bu demo görüşmesinin süresi doldu. Yeniden başlamak için tekrar arayın.",
        "consent": "Yalnızca bu arama için SMS izni verdiniz. İsterseniz kayıt özetini isteyebilirsiniz.",
        "no_sms": "SMS için doğrulanmış bir ABD veya Kanada numarası gerekir. Simülasyonda gerçek mesaj gönderilmez.",
        "no_supervisor": "Bu demoda şu an bir görevli yok. Gerçek bir acil durumda yerel acil yardım numaranızı arayın.",
        "transfer": "Sizi demo sorumlusuna bağlıyorum. Lütfen bekleyin.",
        "retry": "Bu demo gerçek ekip göndermez. Acil bir durumda yerel acil yardım numaranızı arayın. Hangi sokak veya bölge için arıyorsunuz?",
        "offline": "Demo asistanına ulaşılamıyor. Gerçek bir acil durumda telefonu kapatıp yerel acil yardım numaranızı arayın.",
    },
}

_STATES = {
    "en-US": ("open", "awaiting a crew", "crew dispatched", "escalated"),
    "es-US": ("abierto", "en espera de una unidad", "unidad enviada", "remitido al supervisor"),
    "tr-TR": ("açık", "ekip bekleniyor", "ekip yönlendirildi", "sorumluya iletildi"),
}
_ORDER = ("OPEN", "AWAITING_UNIT", "DISPATCHED", "ESCALATED")


def ticket_status(language: str, ticket: dict) -> str:
    copy = MESSAGES[language]
    state = dict(zip(_ORDER, _STATES[language])).get(ticket["status"], ticket["status"])
    unit = ticket.get("assigned_unit_id")
    return copy["status"].format(ticket=ticket["incident_id"], sector=ticket["sector"], state=state,
                                 unit=copy["assigned"].format(unit=unit) if unit else "").strip()

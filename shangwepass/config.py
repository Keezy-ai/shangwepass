"""Settings, read once from environment variables (and .env in development)."""
import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


def env(name: str, default: str = "") -> str:
    """Env var with stray spaces/newlines from copy-paste removed."""
    return os.getenv(name, default).strip()


@dataclass(frozen=True)
class Settings:
    supabase_url: str = env("SUPABASE_URL", "").rstrip("/")
    supabase_publishable_key: str = env("SUPABASE_PUBLISHABLE_KEY", "")
    # sb_secret_... or legacy service_role key. Only needed to confirm payments.
    supabase_secret_key: str = env("SUPABASE_SECRET_KEY", "")
    app_url: str = env("APP_URL", "http://localhost:8000").rstrip("/")
    # mock | sandbox | production
    payments_mode: str = env("PAYMENTS_MODE", "mock")
    mpesa_consumer_key: str = env("MPESA_CONSUMER_KEY", "")
    mpesa_consumer_secret: str = env("MPESA_CONSUMER_SECRET", "")
    mpesa_shortcode: str = env("MPESA_SHORTCODE", "174379")
    mpesa_passkey: str = env("MPESA_PASSKEY", "")
    mpesa_transaction_type: str = env("MPESA_TRANSACTION_TYPE", "CustomerPayBillOnline")
    mpesa_party_b: str = env("MPESA_PARTY_B", "")
    mpesa_callback_secret: str = env("MPESA_CALLBACK_SECRET", "")
    # Shown on the Contact, Terms and Privacy pages
    support_email: str = env("SUPPORT_EMAIL", "")
    support_phone: str = env("SUPPORT_PHONE", "")
    support_whatsapp: str = env("SUPPORT_WHATSAPP", "")
    commission_percent: str = env("COMMISSION_PERCENT", "5")
    # Ticket SMS through Africa's Talking. SMS_MODE: off | mock | sandbox | live
    at_username: str = env("AT_USERNAME", "")
    at_api_key: str = env("AT_API_KEY", "")
    at_sender_id: str = env("AT_SENDER_ID", "")
    sms_mode_setting: str = env("SMS_MODE", "").lower()
    # Ticket and alert emails through Gmail (an app password from myaccount.google.com/apppasswords)
    gmail_user: str = env("GMAIL_USER", "")
    gmail_app_password: str = env("GMAIL_APP_PASSWORD", "").replace(" ", "")
    email_from_name: str = env("EMAIL_FROM_NAME", "ShangwePass")
    local_dev: bool = not os.getenv("VERCEL")
    # The "Simulate payment" button hands out real tickets without payment, so it is off on the
    # live site unless ALLOW_TEST_PAYMENTS=yes is set on purpose (e.g. for a demo).
    # Preview deployments share the live database, so they don't get it automatically either.
    allow_test_payments: bool = (not os.getenv("VERCEL")
                                 or os.getenv("ALLOW_TEST_PAYMENTS", "").lower() == "yes")
    # Vercel sends "Authorization: Bearer <CRON_SECRET>" on cron calls when this is set.
    cron_secret: str = env("CRON_SECRET", "")

    @property
    def mode(self) -> str:
        return self.payments_mode if self.payments_mode in ("sandbox", "production") else "mock"

    # Safaricom's sandbox only accepts its test paybill, so the real till/store numbers
    # are used only when PAYMENTS_MODE=production.
    SANDBOX_SHORTCODE = "174379"

    @property
    def stk_shortcode(self) -> str:
        return self.mpesa_shortcode if self.mode == "production" else self.SANDBOX_SHORTCODE

    @property
    def stk_party_b(self) -> str:
        return (self.mpesa_party_b or self.mpesa_shortcode) if self.mode == "production" else self.SANDBOX_SHORTCODE

    @property
    def stk_transaction_type(self) -> str:
        return self.mpesa_transaction_type if self.mode == "production" else "CustomerPayBillOnline"

    @property
    def sms_mode(self) -> str:
        """off | mock | sandbox | live. Without an API key: mock locally, off on Vercel.
        If SMS_MODE isn't set, a key means sandbox (username "sandbox" or empty) or live."""
        mode = self.sms_mode_setting if self.sms_mode_setting in ("off", "mock", "sandbox", "live") else ""
        if mode in ("off", "mock"):
            return mode
        if not self.at_api_key:
            return "mock" if self.local_dev else "off"
        return mode or ("sandbox" if self.at_username in ("", "sandbox") else "live")

    @property
    def email_mode(self) -> str:
        """live with Gmail details, otherwise mock locally (logged only) and off on Vercel."""
        if self.gmail_user and self.gmail_app_password:
            return "live"
        return "mock" if self.local_dev else "off"

    @property
    def secure_cookies(self) -> bool:
        return self.app_url.startswith("https://")


settings = Settings()

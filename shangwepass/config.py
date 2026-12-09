"""Settings, read once from environment variables (and .env in development)."""
import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    supabase_url: str = os.getenv("SUPABASE_URL", "").rstrip("/")
    supabase_publishable_key: str = os.getenv("SUPABASE_PUBLISHABLE_KEY", "")
    # sb_secret_... or legacy service_role key. Only needed to confirm payments.
    supabase_secret_key: str = os.getenv("SUPABASE_SECRET_KEY", "")
    app_url: str = os.getenv("APP_URL", "http://localhost:8000").rstrip("/")
    # mock | sandbox | production
    payments_mode: str = os.getenv("PAYMENTS_MODE", "mock")
    mpesa_consumer_key: str = os.getenv("MPESA_CONSUMER_KEY", "")
    mpesa_consumer_secret: str = os.getenv("MPESA_CONSUMER_SECRET", "")
    mpesa_shortcode: str = os.getenv("MPESA_SHORTCODE", "174379")
    mpesa_passkey: str = os.getenv("MPESA_PASSKEY", "")
    mpesa_transaction_type: str = os.getenv("MPESA_TRANSACTION_TYPE", "CustomerPayBillOnline")
    mpesa_party_b: str = os.getenv("MPESA_PARTY_B", "")
    mpesa_callback_secret: str = os.getenv("MPESA_CALLBACK_SECRET", "")
    # The "Simulate payment" button hands out real tickets without payment, so it is off on the
    # live site unless ALLOW_TEST_PAYMENTS=yes is set on purpose (e.g. for a demo).
    allow_test_payments: bool = (os.getenv("VERCEL_ENV") != "production"
                                 or os.getenv("ALLOW_TEST_PAYMENTS", "").lower() == "yes")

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
    def secure_cookies(self) -> bool:
        return self.app_url.startswith("https://")


settings = Settings()

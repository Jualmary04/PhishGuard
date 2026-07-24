import time
import threading
import logging
from app.core.config import settings
from app.core.database import SessionLocal
from app.models import models
from app.services.gmail_oauth_service import GmailOAuthService

logger = logging.getLogger("phishguard.gmail")

class GmailListener(threading.Thread):
    def __init__(self):
        super().__init__()
        self.daemon = True
        self.running = False
        
    def run(self):
        self.running = True
        logger.info("[GMAIL-LISTENER] Gmail API background listener thread started.")
        while self.running:
            try:
                self.check_active_accounts()
            except Exception as e:
                logger.error(f"[GMAIL-LISTENER] Error checking Gmail API inboxes: {str(e)}")
            
            # Poll interval check
            time.sleep(settings.GMAIL_POLL_INTERVAL_SEC)
            
    def stop(self):
        self.running = False
        logger.info("[GMAIL-LISTENER] Stopping Gmail API background listener thread.")

    def check_active_accounts(self):
        db = SessionLocal()
        try:
            # Query all active connected accounts
            accounts = db.query(models.GmailAccount).filter(
                models.GmailAccount.is_active == True
            ).all()
            
            for acc in accounts:
                logger.info(f"[GMAIL-LISTENER] Starting polling sync for account: {acc.email_address}")
                try:
                    res = GmailOAuthService.sync_single_account(db, acc)
                    logger.info(f"[GMAIL-LISTENER] Sync finished for {acc.email_address}: {res}")
                except Exception as ex:
                    logger.error(f"[GMAIL-LISTENER] Failed syncing account {acc.email_address}: {str(ex)}")
        finally:
            db.close()

# Global reference for listener thread
_gmail_listener = None

def start_gmail_listener():
    global _gmail_listener
    if _gmail_listener is None or not _gmail_listener.is_alive():
        _gmail_listener = GmailListener()
        _gmail_listener.start()
        logger.info("[GMAIL-LISTENER] Gmail Automated Monitor Activated.")
            
def stop_gmail_listener():
    global _gmail_listener
    if _gmail_listener is not None:
        _gmail_listener.stop()
        _gmail_listener = None

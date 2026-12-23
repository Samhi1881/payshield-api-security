"""PayPal REST adapter for sandbox order creation and webhook verification."""
import os, requests
class PayPalConfigurationError(RuntimeError): pass
class PayPalClient:
    def __init__(self,timeout:float=8.0):
        self.client_id=os.getenv("PAYPAL_CLIENT_ID"); self.secret=os.getenv("PAYPAL_CLIENT_SECRET")
        self.webhook_id=os.getenv("PAYPAL_WEBHOOK_ID")
        self.base=os.getenv("PAYPAL_BASE_URL","https://api-m.sandbox.paypal.com").rstrip("/")
        self.timeout=timeout
        if not self.client_id or not self.secret: raise PayPalConfigurationError("PayPal credentials are required.")
    def access_token(self):
        r=requests.post(self.base+"/v1/oauth2/token",auth=(self.client_id,self.secret),
          headers={"Accept":"application/json"},data={"grant_type":"client_credentials"},timeout=self.timeout)
        r.raise_for_status(); token=r.json().get("access_token")
        if not token: raise PayPalConfigurationError("PayPal returned no access token.")
        return token
    def create_order(self,amount:str,currency:str,return_url:str,cancel_url:str):
        token=self.access_token()
        r=requests.post(self.base+"/v2/checkout/orders",headers={"Authorization":"Bearer "+token},
          json={"intent":"CAPTURE","purchase_units":[{"amount":{"currency_code":currency,"value":amount}}],
          "payment_source":{"paypal":{"experience_context":{"return_url":return_url,"cancel_url":cancel_url}}}},
          timeout=self.timeout)
        r.raise_for_status(); return r.json()
    def verify_webhook(self,headers:dict,event:dict)->bool:
        if not self.webhook_id: raise PayPalConfigurationError("PAYPAL_WEBHOOK_ID is required.")
        payload={"auth_algo":headers.get("PAYPAL-AUTH-ALGO"),"cert_url":headers.get("PAYPAL-CERT-URL"),
        "transmission_id":headers.get("PAYPAL-TRANSMISSION-ID"),"transmission_sig":headers.get("PAYPAL-TRANSMISSION-SIG"),
        "transmission_time":headers.get("PAYPAL-TRANSMISSION-TIME"),"webhook_id":self.webhook_id,"webhook_event":event}
        r=requests.post(self.base+"/v1/notifications/verify-webhook-signature",
          headers={"Authorization":"Bearer "+self.access_token(),"Content-Type":"application/json"},
          json=payload,timeout=self.timeout)
        r.raise_for_status(); return r.json().get("verification_status")=="SUCCESS"

import os
import requests
from dotenv import load_dotenv

load_dotenv()

PAYPAL_CLIENT_ID = os.getenv("PAYPAL_CLIENT_ID")
PAYPAL_CLIENT_SECRET = os.getenv("PAYPAL_CLIENT_SECRET")
# Use sandbox endpoint for hackathon testing
PAYPAL_BASE_URL = "https://api-m.sandbox.paypal.com"

def get_paypal_access_token():
    """Generates OAuth token from PayPal Sandbox credentials."""
    url = f"{PAYPAL_BASE_URL}/v1/oauth2/token"
    headers = {"Accept": "application/json", "Accept-Language": "en_US"}
    data = {"grant_type": "client_credentials"}
    
    response = requests.post(url, headers=headers, data=data, auth=(PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET))
    
    if response.status_code != 200:
        raise Exception(f"Failed to authenticate with PayPal: {response.text}")
        
    return response.json()["access_token"]

def create_paypal_order(amount: str, currency: str = "USD"):
    """Creates a standard PayPal Sandbox order."""
    token = get_paypal_access_token()
    url = f"{PAYPAL_BASE_URL}/v2/checkout/orders"
    
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    }
    
    payload = {
        "intent": "CAPTURE",
        "purchase_units": [
            {
                "amount": {
                    "currency_code": currency,
                    "value": amount
                }
            }
        ]
    }
    
    response = requests.post(url, headers=headers, json=payload)
    
    if response.status_code not in [200, 201]:
        raise Exception(f"Failed to create PayPal order: {response.text}")
        
    return response.json()
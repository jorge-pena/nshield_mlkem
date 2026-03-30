import logging
import base64
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Tuple, Union

# Import the existing ML-KEM generator script
from nshield_mlkem import MLKEMKeyGenerator

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("MlKemFastApi")

app = FastAPI(
    title="nShield ML-KEM Hardware Service",
    description="Hexagonal Architecture outbound port adapter for native HSM post-quantum cryptography.",
    version="1.0.0"
)

# Initialize the Native HSM Generator
generator = MLKEMKeyGenerator(module_id=1, scheme="MLKEM768")

# --- Models ---

class EncapsulateRequest(BaseModel):
    pubKeyIdentifier: str

class EncapsulateResponse(BaseModel):
    encapsulation_b64: str
    shared_secret_b64: str

class DecryptRequest(BaseModel):
    privKeyIdentifier: str
    encapsulation_b64: str
    iv_b64: str
    cryptogram_b64: str

class DecryptResponse(BaseModel):
    plaintext_b64: str

class GenerateRequest(BaseModel):
    ident: str
    app_name: Optional[str] = "simple"

class ExportPublicKeyRequest(BaseModel):
    ident: str
    app_name: Optional[str] = "simple"
    out_format: Optional[str] = "x509-pem"

class GenerateResponse(BaseModel):
    success: bool
    message: str

class ExportPublicKeyResponse(BaseModel):
    public_key: str
    format: str
    encoding: str

# --- Endpoints ---

@app.post("/api/v1/mlkem/encapsulate", response_model=EncapsulateResponse)
async def encapsulate(request: EncapsulateRequest):
    """
    Executes hardware-backed ML-KEM encapsulation (DeriveKeyEx) against the specified Public Key identifier.
    Returns the ciphertext Encapsulation and the generated AES-256 symmetric Shared Secret.
    """
    try:
        result = generator.encapsulate_hardware(request.pubKeyIdentifier)
        if not result:
            raise HTTPException(status_code=500, detail="Hardware encapsulation returned None. Check HSM logs.")
            
        encapsulation, shared_secret = result
        
        return EncapsulateResponse(
            encapsulation_b64=base64.b64encode(encapsulation).decode('utf-8'),
            shared_secret_b64=base64.b64encode(shared_secret).decode('utf-8')
        )
    except Exception as e:
        logger.error(f"Encapsulation endpoint failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/mlkem/decapsulate-decrypt", response_model=DecryptResponse)
async def decapsulate_and_decrypt(request: DecryptRequest):
    """
    Executes native Hardware ML-KEM decapsulation to restore the symmetric AES-256 target key, 
    then immediately invokes the Hardware AES-GCM mechanism to decrypt the attached payload.
    """
    try:
        encapsulation_bytes = base64.b64decode(request.encapsulation_b64)
        iv_bytes = base64.b64decode(request.iv_b64)
        cryptogram_bytes = base64.b64decode(request.cryptogram_b64)
        
        plaintext = generator.decapsulate_and_decrypt(
            keyLabel=request.privKeyIdentifier,
            encapsulation=encapsulation_bytes,
            initializationVector=iv_bytes,
            cryptogram=cryptogram_bytes
        )
        
        if plaintext is None:
            raise HTTPException(status_code=500, detail="Hardware decapsulation/decryption rejected the payload.")
            
        return DecryptResponse(
            plaintext_b64=base64.b64encode(plaintext).decode('utf-8')
        )
    except ValueError as ve:
        logger.error(f"Base64 Decoding failed: {ve}")
        raise HTTPException(status_code=400, detail="Invalid Base64 formatting in payload arrays.")
    except Exception as e:
        logger.error(f"Decryption endpoint failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/mlkem/generate-mlkem-keypair", response_model=GenerateResponse)
async def generate_mlkem_keypair(request: GenerateRequest):
    """
    Generates a new ML-KEM key pair natively within the HSM and stores it persistently in KMData.
    """
    try:
        success = generator.generate(ident=request.ident, app_name=request.app_name)
        if success:
            return GenerateResponse(success=True, message=f"Key {request.app_name}_{request.ident} successfully generated.")
        else:
            raise HTTPException(status_code=500, detail="Hardware generation failed. Check HSM logs.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Generation endpoint failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/v1/mlkem/get-public-mlkem-key", response_model=ExportPublicKeyResponse)
async def get_public_mlkem_key(request: ExportPublicKeyRequest):
    """
    Extracts the ML-KEM public key material for a specified key pair that was previously generated.
    """
    try:
        key_material: Union[bytes, str, None] = generator.export_public_key(
            ident=request.ident, 
            app_name=request.app_name, 
            out_format=request.out_format
        )
        
        if key_material is None:
            raise HTTPException(status_code=404, detail=f"Public Key {request.app_name}_{request.ident} could not be extracted or does not exist.")
            
        encoding = "utf-8"
        if isinstance(key_material, bytes):
            # Encode raw bytes (like 'raw' or 'x509-der') to base64 for JSON transportation
            encoded_key = base64.b64encode(key_material).decode('utf-8')
            encoding = "base64"
        else:
            # It's already a string (like 'x509-pem' or 'hex')
            encoded_key = key_material
            
        return ExportPublicKeyResponse(
            public_key=encoded_key,
            format=request.out_format,
            encoding=encoding
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Public Key extraction endpoint failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    # Bind only to localhost loopback for security isolation from external network interfaces
    uvicorn.run(app, host="127.0.0.1", port=8000)

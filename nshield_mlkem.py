"""
Reusable ML-KEM Key Generator Module for nShield 5c.
Generates ML-KEM keys natively using the nCore Python API (nfpython/nfkm).
Bypasses the nfpybase type parsing bugs for 'MLKEMPrivate' via memory mapping.
"""

import logging
from typing import Optional
import nfpython
import nfkm
import maintypes

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# --- MONKEY PATCH FOR MLKEMPrivate & DKTemplate ---
# nShield 5c's nfpybase.py fails to resolve KeyType__GenParams for MLKEMPrivate,
# defaulting to 'Any' instead. We patch the varstructs lookup for 'Any' 
# to structurally bind to KeyType_MLKEMPrivate_GenParams natively.
try:
    if hasattr(nfpython, 'KeyType') and hasattr(nfpython.KeyType, 'varstructs'):
        nfpython.KeyType.varstructs[('Any', 'KeyType__GenParams')] = nfpython.KeyType_MLKEMPrivate_GenParams
        # Required for importing Encapsulation Data as a BaseKey handle
        if hasattr(nfpython, 'KeyType_SharedSecret_Data'):
            nfpython.KeyType.varstructs[('Any', 'KeyType__Data')] = nfpython.KeyType_SharedSecret_Data
        
        # Patch DKTemplate to correctly resolve its GenParams variadic structure
        # NOTE: nfpybase parser completely crashes when mapping Any to empty arrays.
        # We handle this natively later during the decapsulation method directly by circumventing GenerateKeyPair.
            
    if hasattr(nfpython, 'DeriveMech') and hasattr(nfpython.DeriveMech, 'varstructs'):
        nfpython.DeriveMech.varstructs[('Any', 'DeriveMech__DKParams')] = getattr(nfpython, 'DeriveMech_GenericKEMDecaps_DKParams', type('Dummy', (), {'__init__': lambda s, *a, **k: None}))
except Exception as e:
    logger.warning(f"Failed to apply nfpython.KeyType monkey-patch: {e}")
# --------------------------------------

class MLKEMKeyGenerator:
    """
    Generates ML-KEM key pairs natively using the nCore Python API.
    
    This incorporates a programmatic initialization block that correctly
    constructs the complex Module-protection nested ACLs using nfkm utilities.
    """

    def __init__(self, module_id: int = 1, scheme: str = "MLKEM768"):
        """
        Initialize the key generator natively.

        Args:
            module_id: Target HSM module ID (default: 1)
            scheme: ML-KEM scheme to use (e.g., 'MLKEM512', 'MLKEM768', 'MLKEM1024')
        """
        self.module_id = module_id
        self.scheme = scheme

    def generate(self, ident: str = "key-001", app_name: str = "simple") -> bool:
        """
        Complete key generation workflow natively via nCore.

        Executes the equivalent of: 
        generatekey -b simple protect=module type=MLKEM scheme=<scheme> ident=<ident> module=<module_id>

        Args:
            ident: Key identifier (default: "key-001")
            app_name: Application name (default: "simple")

        Returns:
            True if successful, False otherwise.
        """
        try:
            logger.info(f"Connecting to nShield native API...")
            c = nfpython.connection()
            
            logger.info(f"Building cryptographic {self.scheme} Module-protection ACLs...")
            # 1. Get standard ACLs and flags for Module protection from nfkm
            aclpriv, flags = nfkm.makeaclandflags(c, 0)
            
            # 2. Inject DeriveKeyEx (Decapsulation) for ML-KEM Private Key
            # nCore firmware strictly requires DeriveKeyEx instead of DeriveKey for Post-Quantum algorithms
            pg_derive_priv = nfpython.PermissionGroup()
            act_derive_priv = nfpython.Action()
            act_derive_priv.type = "DeriveKeyEx"
            act_derive_priv.details.mech = "MLKEMDecaps"
            act_derive_priv.details.role = "BaseKey"
            pg_derive_priv.actions = [act_derive_priv]
            
            # Additional wrapper for native Python backwards-compatibility API
            act_derive2 = nfpython.Action()
            act_derive2.type = "DeriveKey"
            pg_derive_priv.actions.append(act_derive2)
            
            aclpriv.groups.append(pg_derive_priv)

            # --- Native MLKEM Encapsulation (Sender side) Support ---
            # Provide base permissions plus wrapping/export natively onto public blobs
            aclpub, target_flags = nfkm.makeaclandflags(c, 0, pubkey=True)
            
            pg_use_pub = nfpython.PermissionGroup()
            # To simulate software encapsulation locally using the HSM engine
            # the public key itself requires DeriveKeyEx/DeriveKey permissions!
            act_encap_ex = nfpython.Action()
            act_encap_ex.type = "DeriveKeyEx"
            act_encap_ex.details.mech = "MLKEMEncaps"
            act_encap_ex.details.role = "BaseKey"
            pg_use_pub.actions.append(act_encap_ex)
            
            act_encap = nfpython.Action()
            act_encap.type = "DeriveKey"
            pg_use_pub.actions.append(act_encap)
            
            aclpub.groups.append(pg_use_pub)

            # 4. Generate KeyPair
            logger.info(f"Generating {self.scheme} key pair (ident: {ident})...")
            cmd_gen = nfpython.Command(cmd="GenerateKeyPair")
            cmd_gen.args.module = self.module_id
            
            # The Certify flag forces the HSM to return a verifiable Generation Certificate
            cmd_gen.args.flags = ["Certify"]
            
            # Set ML-KEM specific struct parameters 
            cmd_gen.args.params.type = "MLKEMPrivate"
            cmd_gen.args.params.params.scheme = self.scheme
            
            # Assign securely compiled ACLs
            cmd_gen.args.aclpriv = aclpriv
            cmd_gen.args.aclpub = aclpub
            
            reply = c.transact(cmd_gen)
            priv_id = reply.reply.keypriv
            pub_id = reply.reply.keypub
            logger.info(f"Execution complete. Private Key ID: {priv_id}, Public Key ID: {pub_id}")
            
            # 5. Extract generation components and assemble full kmdata blob
            logger.info(f"Assembling standard kmdata key blob...")
            key_struct = nfkm.makeblobs(c, flags, priv_id, pub_id)
            
            # 6. Inject the HSM Generation Certificate into the blob (Required for nfkmverify)
            key_struct = nfkm.writecert(c, self.module_id, priv_id, reply.reply.certpriv, key_struct)
            
            # Bind user properties
            key_struct.appname = app_name
            key_struct.ident = ident
            key_struct.name = f"Native{self.scheme}"
            
            # 7. Disperse binary blob structure securely onto KMData persistent disk
            logger.info(f"Writing fully formed {self.scheme} key to kmdata disk...")
            nfkm.recordkey(c, key_struct)
            
            logger.info(f"Key {app_name}_{ident} successfully generated and persisted!")
            return True
            
        except Exception as e:
            logger.error(f"Native Key generation workflow failed: {e}")
            import traceback
            traceback.print_exc()
            return False

    def export_public_key(self, ident: str, app_name: str = "simple", out_format: str = "raw") -> Optional[bytes | str]:
        """
        Extracts the ML-KEM public key material for sharing natively using Cmd_Export.

        Args:
            ident: The key identifier within KMData (e.g., 'ml-kem-768-encapsulated')
            app_name: The application namespace (default: "simple")
            out_format: The encoding format for the exported key ('raw', 'base64', 'hex', 'x509-pem', 'x509-der')

        Returns:
            The Encapsulation Key (ek) encoded in the requested format, or None upon failure.
            If 'raw' or 'x509-der', returns bytes. Otherwise returns str.
        """
        import base64
        import nfpython
        import nfkm
        
        c = None
        key_id = None
        try:
            logger.info(f"Connecting to HSM to natively export public key {app_name}_{ident}...")
            c = nfpython.connection(needworldinfo=True)
            appident = nfkm.KeyIdent(appname=app_name, ident=ident)
            k = nfkm.findkey(c, appident)
            
            if not k.pubblob:
                logger.error(f"Native Key {app_name}_{ident} is missing a public blob.")
                return None
                
            cmd_load = nfpython.Command(cmd='LoadBlob')
            cmd_load.args.blob = k.pubblob
            r_load = c.transact(cmd_load)
            key_id = r_load.reply.idka
            
            cmd_export = nfpython.Command(cmd='Export')
            cmd_export.args.key = key_id
            r_export = c.transact(cmd_export)
            
            # The 'ek' natively rests at the end of the Variadic C-Struct message.
            # Python's Dict proxy fails on some versions, so we cast __dict__ and strip whitespace.
            data_dict = getattr(r_export.reply.data, '__dict__', {})
            inner_data = data_dict.get('data', {})
            if hasattr(inner_data, '__dict__'):
                inner_data = inner_data.__dict__
                
            ek_val = inner_data.get('ek', '')
            if not ek_val:
                try: 
                    ek_val = r_export.reply.data.ek
                except AttributeError:
                    pass
                    
            ek_str = str(ek_val)
            if not ek_str:
                logger.error("Failed to parse MLKEMPublic 'ek' attribute from Variadic struct.")
                return None
                
            clean_hex = ek_str.replace('"', '').replace("'", "").replace('\n', '').replace(' ', '')
            
            try:
                ek_bytes = bytes.fromhex(clean_hex)
            except ValueError as e:
                logger.error(f"Failed to decode returned FIPS hex sequence: {e}")
                return None
                
            logger.debug(f"Successfully unpacked {len(ek_bytes)} bytes of FIPS Encapsulation Key via Cmd_Export.")
            
            if out_format == 'raw':
                return ek_bytes
            elif out_format == 'hex':
                return ek_bytes.hex()
            elif out_format == 'base64':
                return base64.b64encode(ek_bytes).decode('utf-8')
            elif out_format in ('x509-der', 'x509-pem'):
                # Wrap inside standard SubjectPublicKeyInfo using NIST OIDs
                # 2.16.840.1.101.3.4.4.x
                oid_map = {
                    "MLKEM512": b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01',
                    "MLKEM768": b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02',
                    "MLKEM1024": b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03',
                }
                oid_bytes = oid_map.get(self.scheme)
                if not oid_bytes:
                    logger.error(f"Unsupported ML-KEM Scheme for X.509 SPKI formatting: {self.scheme}")
                    return None
                    
                # AlgorithmIdentifier Sequence
                alg_id = b'\x30\x0b' + oid_bytes
                
                # BitString payload
                bit_string_len = 1 + len(ek_bytes)
                if bit_string_len <= 127:
                    bs_header = bytes([0x03, bit_string_len, 0x00])
                else:
                    bs_len_bytes = bit_string_len.to_bytes((bit_string_len.bit_length() + 7) // 8, 'big')
                    bs_header = bytes([0x03, 0x80 | len(bs_len_bytes)]) + bs_len_bytes + b'\x00'
                    
                bit_string = bs_header + ek_bytes
                
                # SPKI Sequence
                spki_seq_len = len(alg_id) + len(bit_string)
                if spki_seq_len <= 127:
                    spki_header = bytes([0x30, spki_seq_len])
                else:
                    seq_len_bytes = spki_seq_len.to_bytes((spki_seq_len.bit_length() + 7) // 8, 'big')
                    spki_header = bytes([0x30, 0x80 | len(seq_len_bytes)]) + seq_len_bytes
                    
                spki_der = spki_header + alg_id + bit_string
                
                if out_format == 'x509-der':
                    return spki_der
                else:
                    b64 = base64.b64encode(spki_der).decode('utf-8')
                    pem = "-----BEGIN PUBLIC KEY-----\n"
                    # Wrap at 64 chars
                    pem += "\n".join(b64[i:i+64] for i in range(0, len(b64), 64))
                    pem += "\n-----END PUBLIC KEY-----\n"
                    return pem
            else:
                logger.error(f"Unknown out_format: {out_format}")
                return None
                
        except Exception as e:
            logger.error(f"Public Key extraction natively failed: {e}")
            return None
        finally:
            # Drop the transient key handle from RAM context upon extraction completion
            if c and key_id:
                try:
                    cmd_destroy = nfpython.Command(cmd='Destroy')
                    cmd_destroy.args.key = key_id
                    c.transact(cmd_destroy)
                except Exception:
                    pass

    def encapsulate_hardware(self, keyLabel: str, app_name: str = "simple") -> Optional[tuple[bytes, bytes]]:
        """
        Derives an AES-256-GCM symmetric key natively via Hardware ML-KEM Encapsulation using the Public Key.
        
        Returns:
            Tuple of (encapsulation_bytes, shared_secret_bytes) or None on failure.
        """
        import nfpython
        import nfkm
        import maintypes
        
        c = None
        pub_key_id = None
        template_id = None
        aes_key_id = None
        
        try:
            logger.info(f"Connecting to HSM for Native Encapsulation over {app_name}_{keyLabel}...")
            c = nfpython.connection(needworldinfo=True)
            appident = nfkm.KeyIdent(appname=app_name, ident=keyLabel)
            k = nfkm.findkey(c, appident)
            
            if not k.pubblob:
                logger.error("Native Public Key is missing a public blob.")
                return None
                
            cmd_load = nfpython.Command(cmd='LoadBlob')
            cmd_load.args.blob = k.pubblob
            r_load = c.transact(cmd_load)
            pub_key_id = r_load.reply.idka
            
            # Create Template Key for Shared Secret (must allow ExportAsPlain so tests script can execute Software AES)
            target_acl, _ = nfkm.makeaclandflags(c, 0, pubkey=True)
            pg_export = nfpython.PermissionGroup()
            act_export = nfpython.Action()
            act_export.type = "OpPermissions"
            act_export.details.perms = ["ExportAsPlain"]
            pg_export.actions.append(act_export)
            target_acl.groups.append(pg_export)
            
            if hasattr(nfpython, "KeyType_DKTemplate_Data"):
                nfpython.KeyType.varstructs[('Any', 'KeyType__Data')] = nfpython.KeyType_DKTemplate_Data
                
            cmd_import_template = nfpython.Command(cmd="Import")
            template_obj_acl, _ = nfkm.makeaclandflags(c, 0, pubkey=True)
            pg_template = nfpython.PermissionGroup()
            act_derive_template = nfpython.Action()
            act_derive_template.type = "DeriveKeyEx"
            act_derive_template.details.mech = "MLKEMEncaps"
            act_derive_template.details.role = "TemplateKey"
            pg_template.actions.append(act_derive_template)
            template_obj_acl.groups.append(pg_template)
            cmd_import_template.args.acl = template_obj_acl 
            
            cmd_import_template.args.data.type = "DKTemplate"
            cmd_import_template.args.data.data.appdata = []
            cmd_import_template.args.data.data.nested_acl = list(bytes(nfpython.marshal(target_acl)))
            
            reply_template = c.transact(cmd_import_template)
            template_id = reply_template.reply.key
            
            # Hook the DKParams Variadic parser to support MLKEMEncaps natively
            if hasattr(maintypes, 'DeriveMech_GenericKEMEncaps_DKParams'):
                maintypes.DeriveMech.varstructs[('Any', 'DeriveMech__DKParams')] = maintypes.DeriveMech_GenericKEMEncaps_DKParams
                maintypes.DeriveMech.varstructs[('MLKEMEncaps', 'DeriveMech__DKParams')] = maintypes.DeriveMech_GenericKEMEncaps_DKParams
            if hasattr(maintypes, 'DeriveMech_GenericKEMEncaps_DKData'):
                maintypes.DeriveMech.varstructs[('MLKEMEncaps', 'DeriveMech__DKData')] = maintypes.DeriveMech_GenericKEMEncaps_DKData
                
            derive_cmd = nfpython.Command(cmd="DeriveKeyEx")
            derive_cmd.args.mech = "MLKEMEncaps"
            derive_cmd.args.templates = [template_id]
            derive_cmd.args.inputkeys = [pub_key_id]
            derive_cmd.args.params.keytype = "Rijndael"
            
            derive_rep = c.transact(derive_cmd)
            aes_key_id = derive_rep.reply.keys[0]
            encapsulation_bytes = bytes(derive_rep.reply.result.data.c)
            
            # Export AES Key to Python for software AES-256 file encryption
            cmd_export = nfpython.Command(cmd="Export")
            cmd_export.args.key = aes_key_id
            export_rep = c.transact(cmd_export)
            
            data_dict = getattr(export_rep.reply.data, '__dict__', {})
            inner_data = data_dict.get('data', {})
            if hasattr(inner_data, '__dict__'):
                inner_data = inner_data.__dict__
            
            shared_secret_bytes = None
            if 'k' in inner_data:
                shared_secret_bytes = bytes(inner_data['k'])
            elif hasattr(export_rep.reply.data.data, 'k'):
                shared_secret_bytes = bytes(export_rep.reply.data.data.k)
            else:
                logger.error("Could not find 'k' inside AES native Export Key payload")
                return None
                
            return encapsulation_bytes, shared_secret_bytes
            
        except Exception as e:
            logger.error(f"Hardware native generation failed: {e}")
            return None
        finally:
            if c:
                for tid in [pub_key_id, template_id, aes_key_id]:
                    if tid:
                        try:
                            cdestroy = nfpython.Command(cmd='Destroy')
                            cdestroy.args.key = tid
                            c.transact(cdestroy)
                        except Exception:
                            pass

    def decapsulate_and_decrypt(self, keyLabel: str, encapsulation: bytes, initializationVector: bytes, cryptogram: bytes, app_name: str = "simple") -> Optional[bytes]:
        """
        Derives an AES-256-GCM symmetric key via ML-KEM decapsulation and uses it to decrypt a payload natively.

        Args:
            keyLabel: The identifier of the ML-KEM Private Key in KMData
            encapsulation: The Byte array containing the shared secret
            initializationVector: The IV for AES-256-GCM decryption
            cryptogram: The GCM ciphertext combined with the 16-byte authentication tag
            app_name: The application namespace (default: "simple")

        Returns:
            The decrypted data bytes, or None upon failure.
        """
        import nfpython

        c = None
        priv_key_id = None
        ciphertext_id = None
        template_id = None
        aes_gcm_key_id = None
        
        try:
            logger.info(f"Connecting to HSM for Decapsulation of {app_name}_{keyLabel}...")
            c = nfpython.connection(needworldinfo=True)
            
            # --- 1. Load ML-KEM Private Key (WrapKey) ---
            appident = nfkm.KeyIdent(appname=app_name, ident=keyLabel)
            k = nfkm.findkey(c, appident)
            
            cmd_load_priv = nfpython.Command(cmd='LoadBlob')
            cmd_load_priv.args.blob = k.privblob
            r_load_priv = c.transact(cmd_load_priv)
            priv_key_id = r_load_priv.reply.idka
            logger.debug(f"Loaded ML-KEM Private Key handle (WrapKey): {priv_key_id}")
            
            # INSPECT: Dump the ACL of the Private Key to see if DeriveKey is allowed
            get_acl_cmd = nfpython.Command(cmd="GetACL")
            get_acl_cmd.args.key = priv_key_id
            try:
                get_acl_rep = c.transact(get_acl_cmd)
                logger.info(f"--- ACL Dump for ML-KEM Private Key ({priv_key_id}) ---")
                for gi, group in enumerate(get_acl_rep.reply.acl.groups):
                    logger.info(f"  Group {gi}:")
                    for ai, action in enumerate(group.actions):
                        logger.info(f"    Action {ai}: Type={action.type}")
                        if action.type == "OpPermissions":
                            logger.info(f"      Perms: {action.details.perms}")
                        elif action.type == "DeriveKey":
                            logger.info(f"      DeriveMech: {action.details.mech}")
                            logger.info(f"      Role: {action.details.role}")
                        elif action.type == "DeriveKeyEx":
                            logger.info(f"      DeriveMech: {action.details.mech}")
                            logger.info(f"      Role: {action.details.role}")
                            if hasattr(action.details, 'params'):
                                logger.info(f"      Params: {action.details.params}")
            except Exception as e:
                logger.error(f"Failed to dump ACL: {e}")
            logger.info("-----------------------------------------------------")

            # --- 2. Create Template Key for Derived AES Key (TemplateKey) ---
            # We must create a Template Key in RAM to grant "Rijndael" Decrypt permissions
            logger.info("Generating in-RAM Template ACL for AES derivation...")
            target_acl, target_flags = nfkm.makeaclandflags(c, 0, pubkey=True)
            
            # Add AES Decrypt permissions to the target ACL explicitly
            pg_decrypt = nfpython.PermissionGroup()
            
            act_decrypt = nfpython.Action()
            act_decrypt.type = "OpPermissions"
            act_decrypt.details.perms = ["Decrypt"]
            pg_decrypt.actions.append(act_decrypt)
            
            act_makeblob = nfpython.Action()
            act_makeblob.type = "MakeBlob"
            pg_decrypt.actions.append(act_makeblob)
            
            act_makearchiveblob = nfpython.Action()
            act_makearchiveblob.type = "MakeArchiveBlob"
            pg_decrypt.actions.append(act_makearchiveblob)
            
            target_acl.groups.append(pg_decrypt)
            
            # BYPASS: GenerateKeyPair crashes globally for missing KeyType__GenParams on Any in python wrapper.
            # We use Cmd_Import of a dummy DKTemplate instead. 
            # We must map 'Any' globally to KeyType_DKTemplate_Data to permit Import!
            if hasattr(nfpython, "KeyType_DKTemplate_Data"):
                nfpython.KeyType.varstructs[('Any', 'KeyType__Data')] = nfpython.KeyType_DKTemplate_Data
            else:
                import nfpybase
                class DummyDKTemplateData(nfpybase.Struct):
                    typename = 'KeyType_DKTemplate_Data'
                    _members=[
                        ('appdata', nfpybase.ByteBlock, (), {'MaxLength': '64', 'Sensitive': 'empty'}),
                        ('nested_acl', nfpybase.ByteBlock, (), {'MaxLength': '262140'}),
                    ]
                nfpython.KeyType.varstructs[('Any', 'KeyType__Data')] = DummyDKTemplateData
                nfpython.KeyType.varstructs[('DKTemplate', 'KeyType__Data')] = DummyDKTemplateData

            # The nCore Python type mapping for Import directly feeds into the `.data` payload variadic!
            cmd_import_template = nfpython.Command(cmd="Import")
            # The outer ACL for the TemplateKey object itself (in RAM)
            template_obj_acl, _ = nfkm.makeaclandflags(c, 0, pubkey=True)
            pg_template = nfpython.PermissionGroup()
            
            act_derive_template = nfpython.Action()
            act_derive_template.type = "DeriveKeyEx"
            act_derive_template.details.mech = "MLKEMDecaps"
            act_derive_template.details.role = "TemplateKey"
            pg_template.actions.append(act_derive_template)
            
            template_obj_acl.groups.append(pg_template)
            cmd_import_template.args.acl = template_obj_acl 
            cmd_import_template.args.data.type = "DKTemplate"
            cmd_import_template.args.data.data.appdata = []
            
            # Pack the required Rijndael decryption ACL natively into the nested structure payload
            cmd_import_template.args.data.data.nested_acl = list(bytes(nfpython.marshal(target_acl)))
            
            reply_template = c.transact(cmd_import_template)
            template_id = reply_template.reply.key
            logger.debug(f"Template Key created (TemplateKey): {template_id}")

            # Restore Wrapped class required by encapsulation payload after workaround 
            if hasattr(nfpython, 'KeyType_SharedSecret_Data'):
                nfpython.KeyType.varstructs[('Any', 'KeyType__Data')] = nfpython.KeyType_SharedSecret_Data

            # --- 3. Import Encapsulation bytes as BaseKey (KeyType_Wrapped) ---
            # --- 3. Derive AES Key (Decapsulate via params.c) ---
            logger.info("Executing Cmd_DeriveKey parameterizing ciphertext `c` natively...")
            
            # Hook the DKParams Variadic parser to support MLKEMDecaps parameter instantiation natively
            if hasattr(maintypes, 'DeriveMech_GenericKEMDecaps_DKParams'):
                maintypes.DeriveMech.varstructs[('Any', 'DeriveMech__DKParams')] = maintypes.DeriveMech_GenericKEMDecaps_DKParams
                
            derive_cmd = nfpython.Command(cmd="DeriveKeyEx")
            derive_cmd.args.mech = "MLKEMDecaps"
            
            # Cmd_DeriveKeyEx separates inputkeys from template keys!
            # The base key is the ML-KEM Private Key. The template establishes the ACL of the result.
            derive_cmd.args.templates = [template_id]
            derive_cmd.args.inputkeys = [priv_key_id]
            
            # The ciphertext `c` is injected directly into params, NOT imported to RAM!
            # The structure `DeriveMech_GenericKEMDecaps_DKParams` handles `c` directly.
            derive_cmd.args.params.keytype = "Rijndael"
            
            # Type requires exact byte block matching
            derive_cmd.args.params.c = list(encapsulation)
            
            derive_rep = c.transact(derive_cmd)
            aes_gcm_key_id = derive_rep.reply.keys[0]
            logger.info(f"Derived AES-GCM target Key handle successfully: {aes_gcm_key_id}")

            # --- 5. Decrypt Payload ---
            # Cryptogram format standard: Ciphertext || Authentication Tag (16 bytes)
            if len(cryptogram) < 16:
                logger.error("Cryptogram is too short to contain a valid authentication tag.")
                return None
                
            ciphertext_bytes = cryptogram[:-16]
            auth_tag_bytes = cryptogram[-16:]
            
            logger.info("Executing AES-256-GCM hardware decryption...")
            # Hook the Mech Variadic parser to support Decrypt parameter instantiation natively
            if hasattr(maintypes, 'Mech_GenericGCM128_Cipher'):
                maintypes.Mech.varstructs[('Any', 'Mech__Cipher')] = maintypes.Mech_GenericGCM128_Cipher
            if hasattr(maintypes, 'Mech_GenericGCM128_IV'):
                maintypes.Mech.varstructs[('Any', 'Mech__IV')] = maintypes.Mech_GenericGCM128_IV
                
            decrypt_cmd = nfpython.Command(cmd="Decrypt")
            decrypt_cmd.args.key = aes_gcm_key_id
            decrypt_cmd.args.mech = "RijndaelmGCM"
            decrypt_cmd.args.reply_type = "Bytes"
            
            decrypt_cmd.args.cipher.mech = "RijndaelmGCM"
            
            # Since Any variadic parser is globally bypassed, `iv` and `data` are 
            # direct instances of their concrete classes, rather than Variadic wrappers!
            decrypt_cmd.args.cipher.iv.iv = list(initializationVector)
            decrypt_cmd.args.cipher.iv.header = []
            decrypt_cmd.args.cipher.iv.taglen = 16
            
            decrypt_cmd.args.cipher.data.cipher = list(ciphertext_bytes)
            decrypt_cmd.args.cipher.data.tag = list(auth_tag_bytes)

            decrypt_rep = c.transact(decrypt_cmd)
            plaintext = decrypt_rep.reply.plain.data.data
            
            logger.info("Successfully decrypted hardware payload.")
            return bytes(plaintext)
            
        except nfpython.NFStatusError as e:
            logger.error(f"Hardware Error returned during nCore transaction: {e}")
            return None
        except Exception as e:
            logger.error(f"Hardware Decapsulation/Decryption failed natively: {e}")
            import traceback
            traceback.print_exc()
            return None
        finally:
            # Memory Cleanup
            if c:
                for t_key in [priv_key_id, ciphertext_id, template_id, aes_gcm_key_id]:
                    if t_key:
                        try:
                            cmd_destroy = nfpython.Command(cmd='Destroy')
                            cmd_destroy.args.key = t_key
                            c.transact(cmd_destroy)
                        except Exception:
                            pass

if __name__ == "__main__":
    # Provides test execution block
    generator = MLKEMKeyGenerator(module_id=1, scheme="MLKEM768")
    success = generator.generate(ident="ml-kem-768-encapsulated", app_name="simple")
    if success:
        logger.info("Encapsulated module test passed.")
        
        # Test Public Key Export
        pem_key = generator.export_public_key("ml-kem-768-encapsulated", out_format="x509-pem")
        if pem_key:
            logger.info("Successfully extracted ML-KEM Public Key (PEM):\n" + pem_key)
        else:
            logger.error("Failed to extract PEM key.")
    else:
        logger.error("Encapsulated module test failed.")

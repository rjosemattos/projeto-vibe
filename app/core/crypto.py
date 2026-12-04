"""Serviço de criptografia das regras confidenciais (AES-256-GCM + índice cego).

Garantias:
1. Os termos confidenciais são cifrados em repouso com AES-256-GCM, usando um nonce aleatório de 96 bits por cifragem.
2. A integridade e a autenticidade são verificadas pela tag de autenticação do GCM.
3. O índice cego (HMAC-SHA256) permite detectar termos duplicados sem decifrar nada.
4. A máscara (ex.: 'C***R') impede que o termo original apareça em listagens ou na interface.

Também contém as funções do backup do cofre, protegido por uma senha escolhida pelo usuário.
"""

import base64
import hashlib
import hmac
import os
import secrets
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:
    from app.core.logging import get_logger
    logger = get_logger(__name__)
except ImportError:
    import logging
    logger = logging.getLogger(__name__)


def _read_key_setting(name: str) -> str:
    """Lê uma chave do ambiente e, se não houver, de um arquivo `.env` na pasta atual.

    Mantém o comportamento do antigo carregador de configurações: chaves definidas no `.env`
    continuam decifrando os cofres já existentes.
    """
    value = os.getenv(name, "")
    if value:
        return value
    try:
        with open(".env", encoding="utf-8") as env_file:
            for line in env_file:
                key, sep, raw = line.strip().partition("=")
                if sep and key.strip() == name:
                    return raw.strip().strip("'\"")
    except OSError:
        pass
    return ""


# Chave fixa usada pelas primeiras versões. É pública: serve só para migrar cofres antigos.
_LEGACY_AES_KEY = hashlib.sha256(b"prompt-sanitizer-dev-aes-key-change-in-prod").digest()

# Marca os termos cifrados junto com os dados da regra (ID, tag e opções).
_BOUND_PREFIX = "v2:"


class KeyFileError(RuntimeError):
    """Erro gerado quando existe um arquivo de chave, mas ele não pode ser lido."""


class RuleCryptoService:
    """Cifra os termos confidenciais em repouso e calcula o índice cego usado contra duplicidade."""

    def __init__(self, master_key: Optional[bytes] = None, hmac_key: Optional[bytes] = None):
        enc_key_str = _read_key_setting("PROMPT_SANITIZER_ENCRYPTION_KEY")
        blind_key_str = _read_key_setting("PROMPT_SANITIZER_BLIND_INDEX_KEY")

        if master_key:
            self._aes_key = master_key
        elif enc_key_str:
            try:
                decoded = base64.b64decode(enc_key_str)
                if len(decoded) != 32:
                    self._aes_key = hashlib.sha256(decoded).digest()
                else:
                    self._aes_key = decoded
            except Exception:
                self._aes_key = hashlib.sha256(enc_key_str.encode("utf-8")).digest()
        else:
            self._aes_key = self._local_key("aes")

        if hmac_key:
            self._hmac_key = hmac_key
        elif blind_key_str:
            try:
                decoded = base64.b64decode(blind_key_str)
                if len(decoded) != 32:
                    self._hmac_key = hashlib.sha256(decoded).digest()
                else:
                    self._hmac_key = decoded
            except Exception:
                self._hmac_key = hashlib.sha256(blind_key_str.encode("utf-8")).digest()
        else:
            self._hmac_key = self._local_key("blind")

        # Instância reutilizada para cifrar e decifrar todos os termos com a mesma chave.
        self._aesgcm = AESGCM(self._aes_key)

    @staticmethod
    def _local_key(name: str) -> bytes:
        """Devolve a chave aleatória desta instalação, salva na pasta de dados (permissão 0600).

        Um arquivo de chave danificado nunca é sobrescrito: sem ele as regras não podem ser
        decifradas, então o erro é mostrado para o usuário poder restaurar o arquivo.
        """
        from app.core.paths import get_data_dir

        key_path = get_data_dir() / f".{name}.key"
        if key_path.exists():
            try:
                raw = base64.b64decode(key_path.read_text(encoding="ascii").strip(), validate=True)
            except (OSError, ValueError) as exc:
                raise KeyFileError(f"Não foi possível ler a chave em {key_path}.") from exc
            if len(raw) != 32:
                raise KeyFileError(f"O arquivo de chave {key_path} está danificado.")
            return raw

        key = secrets.token_bytes(32)
        try:
            tmp_path = key_path.with_suffix(".tmp")
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(base64.b64encode(key).decode("ascii"))
            os.replace(tmp_path, key_path)
        except OSError as exc:
            # Pasta sem permissão de escrita: o cofre também não será gravado, só a sessão atual funciona.
            logger.error("Não foi possível salvar a chave local: %s", type(exc).__name__)
        return key

    def encrypt(self, plain_text: str, context: Optional[bytes] = None) -> str:
        """Cifra um termo com AES-256-GCM, usando um nonce aleatório de 12 bytes.

        O `context` (dados associados) não é cifrado, mas fica autenticado: se ele mudar, a
        decifragem falha. Retorna Base64 com: nonce (12 bytes) + texto cifrado + tag (16 bytes).
        """
        if not plain_text or not plain_text.strip():
            raise ValueError("O termo para cifragem não pode ser vazio.")

        nonce = secrets.token_bytes(12)
        data = plain_text.strip().encode("utf-8")
        ciphertext = self._aesgcm.encrypt(nonce, data, context)
        encoded = base64.b64encode(nonce + ciphertext).decode("ascii")
        return encoded if context is None else _BOUND_PREFIX + encoded

    def decrypt(self, encrypted_payload: str, context: Optional[bytes] = None) -> str:
        """Decifra o conteúdo, validando a tag de autenticação e o contexto informado."""
        if not encrypted_payload:
            raise ValueError("Payload de cifragem vazio.")
        if self.is_bound(encrypted_payload) != (context is not None):
            raise ValueError("Formato do termo cifrado não corresponde ao esperado.")
        return self._open(self._aesgcm, encrypted_payload.removeprefix(_BOUND_PREFIX), context)

    def decrypt_legacy(self, encrypted_payload: str) -> str:
        """Decifra um termo de versões antigas (sem contexto), com a chave atual ou a chave legada."""
        try:
            return self.decrypt(encrypted_payload)
        except ValueError:
            if self.is_bound(encrypted_payload):
                raise
            return self._open(AESGCM(_LEGACY_AES_KEY), encrypted_payload, None)

    @staticmethod
    def is_bound(encrypted_payload: str) -> bool:
        """True se o termo foi cifrado junto com os dados da regra."""
        return encrypted_payload.startswith(_BOUND_PREFIX)

    @staticmethod
    def _open(cipher: AESGCM, encoded: str, context: Optional[bytes]) -> str:
        try:
            raw_bytes = base64.b64decode(encoded.encode("ascii"))
            if len(raw_bytes) < 28:  # 12 bytes de nonce + 16 bytes da tag de autenticação
                raise ValueError("Payload criptográfico menor que o tamanho mínimo.")
            return cipher.decrypt(raw_bytes[:12], raw_bytes[12:], context).decode("utf-8")
        except Exception as exc:
            raise ValueError("Falha ao decifrar termo: integridade inválida ou chave incorreta.") from exc

    def compute_blind_index(self, term: str) -> str:
        """Gera o HMAC-SHA256 determinístico do termo, usado para achar duplicados sem decifrar."""
        # Normaliza o termo (sem espaços nas pontas e sem diferença de maiúsculas) para que
        # 'CESAR' e 'cesar' gerem o mesmo índice e sejam tratados como o mesmo termo.
        normalized = term.strip().casefold().encode("utf-8")
        return hmac.new(self._hmac_key, normalized, hashlib.sha256).hexdigest()

    @staticmethod
    def mask_term(term: str) -> str:
        """Mascara um termo sensível para exibição segura (ex.: 'CESAR' -> 'C***R')."""
        clean = term.strip()
        length = len(clean)
        if length <= 2:
            return "**"
        if length <= 4:
            return f"{clean[0]}**{clean[-1]}"
        return f"{clean[0]}***{clean[-1]}"


BACKUP_FORMAT = "prompt-sanitizer-rules-backup"
MIN_BACKUP_PASSWORD_LENGTH = 8


def _password_key(password: str, salt: bytes) -> bytes:
    """Deriva uma chave de 256 bits a partir da senha do backup, com scrypt."""
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode("utf-8"))


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def encrypt_backup(data: bytes, password: str) -> dict:
    """Cifra o backup das regras com uma chave derivada da senha do usuário."""
    if len(password) < MIN_BACKUP_PASSWORD_LENGTH:
        raise ValueError(
            f"A senha do backup precisa ter pelo menos {MIN_BACKUP_PASSWORD_LENGTH} caracteres."
        )
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_password_key(password, salt)).encrypt(nonce, data, None)
    return {
        "format": BACKUP_FORMAT,
        "version": 1,
        "kdf": "scrypt",
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }


def decrypt_backup(payload: dict, password: str) -> bytes:
    """Decifra o backup das regras; lança ValueError se a senha estiver errada ou o arquivo tiver sido alterado."""
    if not isinstance(payload, dict) or payload.get("format") != BACKUP_FORMAT or payload.get("version") != 1:
        raise ValueError("Arquivo de backup inválido.")
    try:
        salt = base64.b64decode(payload["salt"])
        nonce = base64.b64decode(payload["nonce"])
        ciphertext = base64.b64decode(payload["ciphertext"])
        return AESGCM(_password_key(password, salt)).decrypt(nonce, ciphertext, None)
    except Exception as exc:
        raise ValueError("Senha incorreta ou arquivo de backup corrompido.") from exc

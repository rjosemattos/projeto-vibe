"""Serviço central do agente desktop para Windows.

Executa todo o pipeline do Prompt Sanitizer no próprio processo, sem rede:
1. Cofre local cifrado com as regras confidenciais do usuário (AES-256-GCM + índice cego HMAC).
2. Ofuscação dos termos confidenciais em uma única passada (CustomObfuscationEngine).
3. Detecção de dados pessoais com validação matemática (DetectionEngine: CPF/CNPJ por módulo 11, cartão por Luhn, chaves de API).
4. Substituição pelas tags padronizadas (SanitizationEngine).
5. Cálculo do risco (RiskAnalyzer: pontuação de 0 a 100 e níveis LOW/MEDIUM/HIGH/CRITICAL).

Também concentra o CRUD das regras confidenciais (criar, listar, editar, excluir) e o backup do cofre.
"""

import hashlib
import json
import shutil
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from app.core.crypto import RuleCryptoService, decrypt_backup, encrypt_backup
from app.core.logging import get_logger
from app.core.paths import get_data_dir
from app.detection.base import Detection
from app.detection.engine import DetectionEngine
from app.models.response import SeverityLevel
from app.models.rules import (
    ConfidentialRuleRecord,
    RuleCreateRequest,
    RuleResponse,
    RuleUpdateRequest,
)
from app.risk.analyzer import RiskAnalyzer
from app.sanitization.custom_engine import CustomObfuscationEngine, DecryptedRule
from app.sanitization.engine import SanitizationEngine

logger = get_logger(__name__)

# Prévia mostrada quando o termo não pode ser decifrado (arquivo alterado ou chave trocada).
UNREADABLE_TERM = "*** (ilegível)"


class RulesStoreError(RuntimeError):
    """Erro gerado quando não é possível salvar o armazenamento de regras criptografadas no disco."""


def get_default_storage_path() -> Path:
    """Retorna o caminho do cofre cifrado (em %APPDATA% no Windows, com alternativa portátil)."""
    return get_data_dir() / "rules.enc.json"


@dataclass
class DesktopSanitizeResult:
    """Resultado de uma sanitização feita pelo agente."""

    original_length: int
    sanitized_text: str
    changed: bool
    total_detections: int
    custom_matches_count: int
    pii_matches_count: int
    risk_level: SeverityLevel
    risk_score: int
    detected_types: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    sanitized_hash: str = ""
    timestamp: str = ""

    @property
    def summary_badge(self) -> str:
        """Mensagem curta e segura para o HUD e as notificações."""
        if not self.changed or self.total_detections == 0:
            return "Nenhum dado sensível detectado (Prompt Seguro)"
        types_str = ", ".join(self.detected_types[:3])
        if len(self.detected_types) > 3:
            types_str += f" +{len(self.detected_types) - 3}"
        return (
            f"{self.total_detections} dado(s) ocultado(s) [{types_str}] • "
            f"Risco {self.risk_level.value} ({self.risk_score}/100)"
        )


class DesktopSanitizerService:
    """Motor de sanitização e CRUD de regras do agente, seguro para uso por várias threads."""

    def __init__(
        self,
        storage_path: Optional[Path] = None,
        crypto_service: Optional[RuleCryptoService] = None,
    ):
        self.storage_path = storage_path or get_default_storage_path()
        self.crypto_service = crypto_service or RuleCryptoService()
        self.detection_engine = DetectionEngine()
        self.sanitization_engine = SanitizationEngine()
        self.risk_analyzer = RiskAnalyzer()

        self._lock = threading.RLock()
        self._rules: Dict[UUID, ConfidentialRuleRecord] = {}
        self._known_sanitized_hashes: set[str] = set()

        # Estatísticas da sessão atual
        self.total_prompts_protected: int = 0
        self.total_entities_redacted: int = 0
        self.last_result: Optional[DesktopSanitizeResult] = None

        self._load_encrypted_store()

    @staticmethod
    def compute_text_hash(text: str) -> str:
        """Calcula a impressão digital SHA-256 do texto, usada para evitar sanitizar o mesmo texto em loop."""
        return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()

    def is_already_sanitized(self, text: str) -> bool:
        """Verifica se o texto é uma saída que o próprio agente sanitizou há pouco."""
        if not text:
            return True
        text_hash = self.compute_text_hash(text)
        with self._lock:
            return text_hash in self._known_sanitized_hashes

    # ------------------------------------------------------------------
    # Gravação local cifrada (o termo nunca fica em texto claro)
    # ------------------------------------------------------------------

    @property
    def _backup_path(self) -> Path:
        """Cópia de segurança automática: espelha o último cofre gravado com sucesso."""
        return self.storage_path.with_suffix(".bak")

    def _load_encrypted_store(self) -> None:
        """Carrega do disco as regras cifradas; se o cofre estiver corrompido, usa a cópia automática."""
        with self._lock:
            if not self.storage_path.exists():
                return
            try:
                self._rules = self._read_store(self.storage_path)
            except Exception as exc:
                logger.error("Falha ao carregar o cofre de regras: %s", type(exc).__name__)
                self._recover_store()
            self._migrate_legacy_records()

    @staticmethod
    def _read_store(path: Path) -> Dict[UUID, ConfidentialRuleRecord]:
        """Lê um arquivo de cofre, sem decifrar os termos. É tudo ou nada: um item inválido gera erro."""
        loaded: Dict[UUID, ConfidentialRuleRecord] = {}
        for item in json.loads(path.read_text(encoding="utf-8")):
            record = ConfidentialRuleRecord(
                id=UUID(item["id"]),
                encrypted_term=item["encrypted_term"],
                term_blind_index=item["term_blind_index"],
                replacement_tag=item["replacement_tag"],
                case_sensitive=bool(item.get("case_sensitive", False)),
                match_whole_word=bool(item.get("match_whole_word", True)),
                created_at=datetime.fromisoformat(item["created_at"]),
                updated_at=datetime.fromisoformat(item["updated_at"]) if item.get("updated_at") else None,
            )
            loaded[record.id] = record
        return loaded

    def _recover_store(self) -> None:
        """Guarda o cofre ilegível como `.corrupt` e restaura a cópia de segurança automática."""
        try:
            self.storage_path.replace(self.storage_path.with_suffix(".corrupt"))
            if self._backup_path.exists():
                self._rules = self._read_store(self._backup_path)
                self._save_encrypted_store()
                logger.error("Cofre de regras restaurado da cópia de segurança automática.")
        except Exception as exc:
            logger.error("Não foi possível restaurar o cofre de regras: %s", type(exc).__name__)

    def _migrate_legacy_records(self) -> None:
        """Recifra cofres de versões antigas no formato atual, que também autentica a tag e as opções.

        Só vale para cofres inteiramente antigos: um termo antigo no meio de termos novos indica que o
        arquivo foi adulterado, e por isso não é aceito.
        """
        if any(self.crypto_service.is_bound(rec.encrypted_term) for rec in self._rules.values()):
            return
        migrated = dict(self._rules)
        for rec in self._rules.values():
            try:
                migrated[rec.id] = self._build_record(
                    rec.id, self.crypto_service.decrypt_legacy(rec.encrypted_term), rec.replacement_tag,
                    rec.case_sensitive, rec.match_whole_word, rec.created_at, rec.updated_at,
                )
            except ValueError:
                continue
        if any(migrated[rule_id] is not rec for rule_id, rec in self._rules.items()):
            self._rules = migrated
            try:
                self._save_encrypted_store()
            except RulesStoreError:
                pass  # já registrado no log; as regras seguem valendo em memória e a migração repete depois

    def _save_encrypted_store(self) -> None:
        """Grava em disco APENAS os textos cifrados (AES-256-GCM) e os índices cegos (HMAC)."""
        with self._lock:
            try:
                self.storage_path.parent.mkdir(parents=True, exist_ok=True)
                payload = [
                    {
                        "id": str(rec.id),
                        "encrypted_term": rec.encrypted_term,
                        "term_blind_index": rec.term_blind_index,
                        "replacement_tag": rec.replacement_tag,
                        "case_sensitive": rec.case_sensitive,
                        "match_whole_word": rec.match_whole_word,
                        "created_at": rec.created_at.isoformat(),
                        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
                    }
                    for rec in sorted(self._rules.values(), key=lambda r: r.created_at)
                ]
                # Grava num arquivo temporário e depois o renomeia por cima do original:
                # assim o cofre nunca fica gravado pela metade se algo falhar no meio.
                temp_path = self.storage_path.with_suffix(".tmp")
                temp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                temp_path.replace(self.storage_path)
            except Exception as exc:
                logger.error("Falha ao salvar o cofre de regras: %s", type(exc).__name__)
                raise RulesStoreError(
                    "Não foi possível salvar as regras no disco. A alteração foi desfeita."
                ) from exc
            try:
                shutil.copyfile(self.storage_path, self._backup_path)
            except OSError as exc:
                logger.warning("Cópia de segurança do cofre não foi atualizada: %s", type(exc).__name__)

    def _commit(self, rules: Dict[UUID, ConfidentialRuleRecord]) -> None:
        """Troca as regras em memória e grava o cofre; se a gravação falhar, volta ao estado anterior."""
        previous = self._rules
        self._rules = rules
        try:
            self._save_encrypted_store()
        except RulesStoreError:
            self._rules = previous
            raise

    # ------------------------------------------------------------------
    # Cifragem de cada regra
    # ------------------------------------------------------------------

    @staticmethod
    def _record_context(rule_id: UUID, tag: str, case_sensitive: bool, match_whole_word: bool) -> bytes:
        """Dados da regra que ficam legíveis no arquivo, mas são autenticados junto com o termo cifrado."""
        return json.dumps([str(rule_id), tag, case_sensitive, match_whole_word]).encode("utf-8")

    def _build_record(
        self,
        rule_id: UUID,
        term: str,
        tag: str,
        case_sensitive: bool,
        match_whole_word: bool,
        created_at: Optional[datetime] = None,
        updated_at: Optional[datetime] = None,
    ) -> ConfidentialRuleRecord:
        """Monta o registro com o termo cifrado; o texto original não é guardado."""
        context = self._record_context(rule_id, tag, case_sensitive, match_whole_word)
        return ConfidentialRuleRecord(
            id=rule_id,
            encrypted_term=self.crypto_service.encrypt(term, context),
            term_blind_index=self.crypto_service.compute_blind_index(term),
            replacement_tag=tag,
            case_sensitive=case_sensitive,
            match_whole_word=match_whole_word,
            created_at=created_at,
            updated_at=updated_at,
        )

    def _decrypt_term(self, rec: ConfidentialRuleRecord) -> str:
        """Decifra o termo; lança ValueError se o termo, a tag ou as opções foram alterados no arquivo."""
        context = self._record_context(rec.id, rec.replacement_tag, rec.case_sensitive, rec.match_whole_word)
        return self.crypto_service.decrypt(rec.encrypted_term, context)

    def _to_response(self, rec: ConfidentialRuleRecord) -> RuleResponse:
        """Versão da regra para a interface: só com a prévia mascarada, nunca o termo original."""
        try:
            masked = self.crypto_service.mask_term(self._decrypt_term(rec))
        except ValueError:
            masked = UNREADABLE_TERM
        return RuleResponse(
            id=rec.id,
            masked_term=masked,
            replacement_tag=rec.replacement_tag,
            case_sensitive=rec.case_sensitive,
            match_whole_word=rec.match_whole_word,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )

    def _ensure_unique(self, term: str, message: str, ignore_id: Optional[UUID] = None) -> None:
        """Recusa termo repetido comparando índices cegos, sem decifrar os termos já cadastrados."""
        blind_index = self.crypto_service.compute_blind_index(term)
        if any(r.term_blind_index == blind_index and r.id != ignore_id for r in self._rules.values()):
            raise ValueError(message)

    # ------------------------------------------------------------------
    # Operações de CRUD dos termos confidenciais
    # ------------------------------------------------------------------

    def create_rule(
        self,
        term: str,
        replacement_tag: str,
        case_sensitive: bool = False,
        match_whole_word: bool = True,
    ) -> RuleResponse:
        """Valida, cifra e grava uma nova regra de termo confidencial."""
        req = RuleCreateRequest(
            term=term,
            replacement_tag=replacement_tag,
            case_sensitive=case_sensitive,
            match_whole_word=match_whole_word,
        )
        with self._lock:
            # C (Create): confere duplicidade, cifra o termo e só então grava o cofre.
            self._ensure_unique(req.term, "Este termo confidencial já está cadastrado.")
            record = self._build_record(
                uuid4(), req.term, req.replacement_tag, req.case_sensitive, req.match_whole_word
            )
            self._commit({**self._rules, record.id: record})
            return self._to_response(record)

    def list_rules(self) -> List[RuleResponse]:
        """Retorna todas as regras com a prévia mascarada (nunca o termo original)."""
        with self._lock:
            # R (Read): cada termo é decifrado só em memória para gerar a prévia mascarada.
            return [self._to_response(rec) for rec in sorted(self._rules.values(), key=lambda r: r.created_at)]

    def update_rule(
        self,
        rule_id: UUID,
        term: Optional[str] = None,
        replacement_tag: Optional[str] = None,
        case_sensitive: Optional[bool] = None,
        match_whole_word: Optional[bool] = None,
    ) -> RuleResponse:
        """Atualiza uma regra existente; os campos que vierem como None mantêm o valor atual."""
        req = RuleUpdateRequest(
            term=term,
            replacement_tag=replacement_tag,
            case_sensitive=case_sensitive,
            match_whole_word=match_whole_word,
        )

        with self._lock:
            current = self._rules.get(rule_id)
            if not current:
                raise KeyError("Regra confidencial não encontrada.")

            # U (Update): sem termo novo, o atual é decifrado em memória para ser cifrado com os novos dados.
            new_term = req.term
            if new_term is None:
                try:
                    new_term = self._decrypt_term(current)
                except ValueError as exc:
                    raise ValueError("O termo desta regra está ilegível. Digite o termo de novo.") from exc
            self._ensure_unique(new_term, "Já existe outra regra cadastrada com este termo.", ignore_id=rule_id)

            # A regra atual não é modificada: um registro novo entra no lugar dela só se a gravação der certo.
            record = self._build_record(
                rule_id,
                new_term,
                current.replacement_tag if req.replacement_tag is None else req.replacement_tag,
                current.case_sensitive if req.case_sensitive is None else req.case_sensitive,
                current.match_whole_word if req.match_whole_word is None else req.match_whole_word,
                current.created_at,
                datetime.now(timezone.utc),
            )
            self._commit({**self._rules, rule_id: record})
            return self._to_response(record)

    def delete_rule(self, rule_id: UUID) -> bool:
        """Exclui uma regra pelo UUID e atualiza o cofre em disco."""
        with self._lock:
            if rule_id not in self._rules:
                return False
            # D (Delete): grava o cofre sem a regra.
            self._commit({key: rec for key, rec in self._rules.items() if key != rule_id})
            return True

    def export_rules(self, destination: Path, password: str) -> int:
        """Grava todas as regras num arquivo de backup protegido por senha; retorna quantas foram exportadas."""
        with self._lock:
            items = [
                {
                    "term": rule.term,
                    "replacement_tag": rule.replacement_tag,
                    "case_sensitive": rule.case_sensitive,
                    "match_whole_word": rule.match_whole_word,
                }
                for rule in self._get_ephemeral_decrypted_rules()
            ]
        # O backup inteiro é cifrado com uma chave derivada da senha (scrypt + AES-256-GCM).
        payload = encrypt_backup(json.dumps(items).encode("utf-8"), password)
        Path(destination).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return len(items)

    def import_rules(self, source: Path, password: str) -> Tuple[int, int]:
        """Importa regras de um arquivo de backup. Retorna (importadas, ignoradas)."""
        try:
            payload = json.loads(Path(source).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("Não foi possível ler o arquivo de backup.") from exc

        # Com a senha errada, decrypt_backup lança ValueError aqui, antes de qualquer regra ser criada.
        items = json.loads(decrypt_backup(payload, password).decode("utf-8"))
        if not isinstance(items, list):
            raise ValueError("Arquivo de backup inválido.")
        imported = skipped = 0
        for item in items:
            try:
                # Reaproveita o create_rule: valida, cifra e recusa termos que já existem.
                self.create_rule(
                    term=item["term"],
                    replacement_tag=item["replacement_tag"],
                    case_sensitive=item.get("case_sensitive", False),
                    match_whole_word=item.get("match_whole_word", True),
                )
                imported += 1
            except (ValueError, KeyError, TypeError):  # termo já cadastrado, inválido ou item malformado
                skipped += 1
        return imported, skipped

    def _get_ephemeral_decrypted_rules(self) -> List[DecryptedRule]:
        """Decifra as regras só em memória, para uma única sanitização."""
        with self._lock:
            decrypted_list: List[DecryptedRule] = []
            for rec in self._rules.values():
                try:
                    plain_term = self._decrypt_term(rec)
                    decrypted_list.append(
                        DecryptedRule(
                            id=str(rec.id),
                            term=plain_term,
                            replacement_tag=rec.replacement_tag,
                            case_sensitive=rec.case_sensitive,
                            match_whole_word=rec.match_whole_word,
                        )
                    )
                except ValueError:
                    continue
            return decrypted_list

    # ------------------------------------------------------------------
    # Pipeline completo de sanitização em tempo real
    # ------------------------------------------------------------------

    def sanitize_prompt(self, prompt_text: str) -> DesktopSanitizeResult:
        """Executa o pipeline completo de sanitização e avaliação de risco sobre um texto."""
        if not prompt_text or not prompt_text.strip():
            return DesktopSanitizeResult(
                original_length=len(prompt_text or ""),
                sanitized_text=prompt_text or "",
                changed=False,
                total_detections=0,
                custom_matches_count=0,
                pii_matches_count=0,
                risk_level=SeverityLevel.LOW,
                risk_score=0,
            )

        with self._lock:
            # 1. Regras confidenciais do usuário (motor de regex de passada única)
            ephemeral_rules = self._get_ephemeral_decrypted_rules()
            custom_sanitized, custom_matches = CustomObfuscationEngine.apply(
                prompt_text, ephemeral_rules
            )
            # Descarta imediatamente as regras decifradas
            del ephemeral_rules

            custom_detections = [
                Detection(
                    type="REGRA_CUSTOMIZADA",
                    start=m.start,
                    end=m.end,
                    confidence=1.0,
                    severity=SeverityLevel.HIGH,
                    strategy="re_custom_rule",
                    raw_value=m.raw_term,
                    normalized_key=f"custom_{m.rule_id}",
                    masked_value=self.crypto_service.mask_term(m.raw_term),
                )
                for m in custom_matches
            ]

            # 2. Detecção de dados pessoais e credenciais (CPF, cartão, e-mail, telefone, chaves de API)
            pii_detections = self.detection_engine.analyze(custom_sanitized)

            # 3. Substituição pelas tags padronizadas
            final_text = self.sanitization_engine.sanitize(custom_sanitized, pii_detections)

            all_detections = custom_detections + pii_detections
            risk_report = self.risk_analyzer.evaluate(all_detections)

            changed = final_text != prompt_text
            sanitized_hash = self.compute_text_hash(final_text)

            if changed:
                self._known_sanitized_hashes.add(sanitized_hash)
                # Limita o tamanho do cache de hashes em memória
                if len(self._known_sanitized_hashes) > 500:
                    self._known_sanitized_hashes.clear()
                    self._known_sanitized_hashes.add(sanitized_hash)

                self.total_prompts_protected += 1
                self.total_entities_redacted += len(all_detections)

            unique_types: List[str] = []
            for d in all_detections:
                if d.type not in unique_types:
                    unique_types.append(d.type)

            result = DesktopSanitizeResult(
                original_length=len(prompt_text),
                sanitized_text=final_text,
                changed=changed,
                total_detections=len(all_detections),
                custom_matches_count=len(custom_matches),
                pii_matches_count=len(pii_detections),
                risk_level=risk_report.risk_level,
                risk_score=risk_report.score,
                detected_types=unique_types,
                reasons=risk_report.reasons,
                sanitized_hash=sanitized_hash,
                timestamp=datetime.now().strftime("%H:%M:%S"),
            )
            self.last_result = result
            return result

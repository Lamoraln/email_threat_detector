import hashlib
import math
from typing import List, Dict, Any


class AttachmentAnalyzer:
    """
    Fase 6: Análisis estático de archivos adjuntos (Optimizado).
    """

    SUSPICIOUS_EXTENSIONS = [
        ".exe", ".bat", ".cmd", ".scr", ".pif", ".vbs", ".js", 
        ".wsf", ".hta", ".jar", ".iso", ".img", ".cpl", ".msi"
    ]

    CONTAINER_EXTENSIONS = [".zip", ".rar", ".7z", ".tar", ".gz"]

    def analyze_attachments(self, attachments: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        analyzed_results = []
        for att in attachments:
            filename = att.get("filename") or ""
            payload = att.get("payload_bytes")
            if payload is None:
                payload = b""

            extension = self._get_extension(filename)
            size_bytes = att.get("size_bytes")
            if size_bytes is None:
                size_bytes = len(payload)
            sha256_hash = hashlib.sha256(payload).hexdigest() if payload else ""
            entropy = self._calculate_shannon_entropy(payload) if payload else 0.0
            
            risk_score = 0.0
            details = []

            if any(filename.lower().endswith(ext) for ext in self.SUSPICIOUS_EXTENSIONS):
                risk_score += 0.9  # Penalización severa por ejecutables/scripts
                details.append(f"ALERTA CRÍTICA: Archivo ejecutable o script peligroso detectado: {extension}")
            elif any(filename.lower().endswith(ext) for ext in self.CONTAINER_EXTENSIONS):
                risk_score += 0.5
                details.append(f"Contenedor comprimido de riesgo potencial: {extension}")

            if entropy > 7.2:
                risk_score += 0.1
                details.append(f"Entropía de Shannon alta ({entropy:.2f}), posible empaquetado o cifrado.")

            risk_score = min(round(risk_score, 2), 1.0)

            analyzed_results.append({
                "filename": filename,
                "extension": extension,
                "size_bytes": size_bytes,
                "sha256": sha256_hash,
                "entropy": round(entropy, 2),
                "attachment_risk_score": risk_score,
                "details": details
            })

        return analyzed_results

    def _get_extension(self, filename: str) -> str:
        if "." in filename:
            return "." + filename.split(".")[-1].lower()
        return ""

    def _calculate_shannon_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        data_len = len(data)
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                probability = count / data_len
                entropy -= probability * math.log2(probability)
        return entropy
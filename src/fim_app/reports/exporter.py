"""Monitoring hodisalarini CSV hisobotga eksport qilish."""


class ReportExporter:
    def export_csv(self, destination: str) -> None:
        raise NotImplementedError("CSV eksporti keyingi bosqichda yoziladi.")

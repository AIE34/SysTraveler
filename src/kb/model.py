"""自编 Linux 故障卡。短句兼顾口述检索和小模型阅读，条件采用同一组证据码。"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Card:
    key: str
    signals: tuple
    title: str
    symptoms: str
    counter: str
    check: str

    @property
    def text(self):
        return "。".join((self.title, self.symptoms, self.counter, self.check))


def card(key, signals, title, symptoms, counter, check):
    return Card(key, tuple(signals.split()), title, symptoms, counter, check)

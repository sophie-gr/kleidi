"""Быстрые проверки скриптов оценки (п. 3.3): запускаются и дают осмысленные цифры."""

from eval import passport_heldout, pii_eval, tco


def test_pii_eval_small(tmp_path):
    res = pii_eval.run(n=10, seed=1, out=tmp_path)
    assert res["micro"]["recall"] > 0.8 and res["micro"]["precision"] > 0.8
    assert (tmp_path / "pii_eval.md").exists()


def test_tco_cloud_lite_hits_minimum_payment(tmp_path):
    res = tco.run(out=tmp_path)
    cloud_lite = next(s for s in res["base"] if s["name"] == "Только облако" and s["tier"] == "Lite")
    assert cloud_lite["monthly_rub"] == 600          # 3,78 млн токенов × 0,065 ₽ < минимального платежа
    hybrid = [s for s in res["base"] if s["name"] == "Гибридная схема"]
    assert all(s["monthly_rub"] > cloud_lite["monthly_rub"] for s in hybrid)


def test_passport_heldout(tmp_path):
    res = passport_heldout.run(n=5, out=tmp_path)
    assert res["recall"]["after"] > res["recall"]["before"]
    assert res["false_alarm"]["after"] == 0
    assert (tmp_path / "passport_heldout.md").exists()

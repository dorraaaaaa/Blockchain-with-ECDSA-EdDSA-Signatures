import bsgs


def test_small_values():
    for k in (0, 1, 2, 999, 1000, bsgs.TOY_N - 1):
        assert bsgs.bsgs(Q=bsgs.mul(k, bsgs.TOY_G)) == k


def test_challenge():
    assert bsgs.mul(bsgs.bsgs(), bsgs.TOY_G) == bsgs.TOY_Q

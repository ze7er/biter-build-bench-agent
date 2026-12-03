"""Source-only estimate of discretization bias for a separable two-dimensional test density."""
import math
import re
from itertools import islice
from src.analysis.source_adapter import walk_files


def estimate(depth, mean, variance, steps=80):
    angles = [0.0, math.pi, 0.5 * math.pi]
    for i in range(3, depth + 1):
        angles.append(angles[i - 1] + math.pi if i % 2 == 0 else 0.5 * angles[(i + 1) // 2])
    nodes = [math.cos(t) for t in angles]
    nodes[2] = 0.0
    divisors = [math.prod(x - v for v in nodes[:k]) for k, x in enumerate(nodes)]

    def basis(x):
        b, prod = [], 1.0
        for xi, divisor in zip(nodes, divisors):
            b.append(prod / divisor)
            prod *= x - xi
        return b

    coeff = []
    for x in nodes:
        value = math.exp(-0.5 * (x - mean) ** 2 / variance)
        coeff.append(value - sum(c * b for c, b in zip(coeff, basis(x))))
    # The two independent Gaussian factors have the same hierarchical coefficients.
    # The level grid retains basis terms with i+j <= depth. A Metropolis chain
    # starting at positive density rejects proposals with negative density.
    axis = [(i + .5) / steps for i in range(steps)]
    factors = [[a * b for a, b in zip(coeff, basis(x))] for x in axis]
    sums = []
    for values in factors:
        running, total = [], 0.0
        for value in values:
            total += value
            running.append(total)
        sums.append(running[::-1])
    mass = first = second = 0.0
    for x, left in zip(axis, factors):
        marginal = sum(max(0, sum(v * w for v, w in zip(left, right))) for right in sums)
        mass += marginal
        first += marginal * x
        second += marginal * x * x
    return second / mass - (first / mass) ** 2


def test_evidence(box, log):
    filenames = set(re.findall(r'File "[^"\n]*/([^/"\n]+\.py)", line', log))
    for path in islice(walk_files(box.root, limit=50000), 12000):
        box.budget.check_time()
        if path.name not in filenames or path.stat().st_size > 128_000:
            continue
        src = box.read(path.relative_to(box.root).as_posix())
        for body in re.split(r'(?m)^\s*def \w+\(', src)[1:]:
            grid = re.search(r'makeSequenceGrid\(\s*2,\s*1,\s*(\d+),\s*"level",\s*"rleja"\)', body)
            gaussian = re.search(r'exp\(\s*-0\.5\s*\*\s*np\.sum\(\(x\s*-\s*([0-9.]+)\)\*\*2\)\s*/\s*([0-9.]+)', body)
            if not grid or not gaussian or 'setDomainTransform' in body or 'variance' not in body:
                continue
            threshold = re.search(r'abs\([^\n]*?\)\s*\)\s*<\s*([0-9.]+)\s*,\s*["\'][^\n]*variance', body, re.I)
            if not threshold:
                continue
            if not re.search(r'Domain\("hypercube",\s*np\.array\(\(0\.0,\s*0\.0\)\),\s*np\.array\(\(1\.0,\s*1\.0\)\)', body):
                continue
            degree, mean, variance = int(grid[1]), float(gaussian[1]), float(gaussian[2])
            if not 3 <= degree <= 32 or not 0 < variance < 1:
                continue
            fine = min(2 * degree, 56)
            coarse_var, fine_var = (estimate(n, mean, variance) for n in [degree, fine])
            if abs(coarse_var - variance) <= float(threshold[1]):
                continue
            return dict(path=path.relative_to(box.root).as_posix(), rule="level/rleja",
                        domain=[[0,1],[0,1]], analytic_variance=variance,
                        asserted_tolerance=float(threshold[1]),
                        configured_depth=degree, estimated_variance=round(coarse_var,6),
                        comparison_depth=fine, comparison_variance=round(fine_var,6),
                        method="80x80 midpoint quadrature of the positive part of the interpolant")
    return None

const dialog = document.getElementById('confirm-dialog');

document.querySelectorAll('.needs-confirm').forEach((button) => {
  button.addEventListener('click', (event) => {
    if (button.dataset.confirmed === 'true') return;
    event.preventDefault();
    const message = button.dataset.confirm || 'Continue?';
    if (!dialog || !dialog.showModal) {
      if (!window.confirm(message)) return;
      button.dataset.confirmed = 'true';
      button.form.requestSubmit(button);
      return;
    }
    const accept = dialog.querySelector('[value="confirm"]');
    dialog.querySelector('#confirm-message').textContent = message;
    accept.textContent = button.textContent.trim();
    accept.className = button.classList.contains('danger') ? 'danger' : 'primary';
    dialog.returnValue = '';
    dialog.addEventListener('close', () => {
      if (dialog.returnValue !== 'confirm') return;
      button.dataset.confirmed = 'true';
      button.form.requestSubmit(button);
    }, { once: true });
    dialog.showModal();
  });
});

// Prevent double submission. Buttons are disabled on the next tick so the
// clicked button's own value is still part of the submitted form.
document.querySelectorAll('form[method="post"]').forEach((form) => {
  form.addEventListener('submit', () => {
    window.setTimeout(() => {
      form.querySelectorAll('button').forEach((button) => { button.disabled = true; });
    }, 0);
  });
});
window.addEventListener('pageshow', (event) => {
  if (event.persisted) window.location.reload();
});

// One-time messages should not reappear when the page is refreshed.
if (/[?&](notice|error)=/.test(window.location.search)) {
  window.history.replaceState(null, '', window.location.pathname);
}

const refreshDelay = Number(document.body.dataset.autoRefresh || 0);
if (refreshDelay > 0) {
  const refreshWhenIdle = () => {
    window.setTimeout(() => {
      const tagName = document.activeElement && document.activeElement.tagName;
      if (tagName === 'INPUT' || tagName === 'SELECT' || tagName === 'TEXTAREA' || (dialog && dialog.open)) {
        refreshWhenIdle();
        return;
      }
      window.location.reload();
    }, refreshDelay);
  };
  refreshWhenIdle();
}

// After a restart request, wait for the old process to stop answering before
// treating a healthy response as the new one.
const restartWatch = document.querySelector('[data-restart-watch]');
if (restartWatch) {
  const started = Date.now();
  let sawOutage = false;
  const check = async () => {
    try {
      const response = await fetch('/healthz', { cache: 'no-store' });
      if (!response.ok) throw new Error('not ready');
      if (sawOutage || Date.now() - started > 45000) {
        window.location.assign('/login');
        return;
      }
    } catch (error) {
      sawOutage = true;
    }
    window.setTimeout(check, 2000);
  };
  window.setTimeout(check, 2500);
}

// On phones the navigation is a horizontally scrolling row; keep the current
// page's tab in view instead of leaving it clipped at the edge.
const currentNav = document.querySelector('.sidebar nav [aria-current]');
if (currentNav) {
  const nav = currentNav.parentElement;
  if (nav.scrollWidth > nav.clientWidth) {
    const offset = currentNav.getBoundingClientRect().left - nav.getBoundingClientRect().left;
    nav.scrollLeft += offset - (nav.clientWidth - currentNav.offsetWidth) / 2;
  }
}

// Dialogs opened from a button, such as the 12-month SES cost history.
document.querySelectorAll('[data-dialog-open]').forEach((button) => {
  const target = document.getElementById(button.dataset.dialogOpen);
  if (!target || !target.showModal) {
    button.hidden = true;
    return;
  }
  button.addEventListener('click', () => target.showModal());
  // A click on the backdrop lands on the dialog element itself.
  target.addEventListener('click', (event) => {
    if (event.target === target) target.close();
  });
});

// Column charts. The server embeds the data as JSON; drawing here, at the
// container's real width, keeps text and bars crisp on every screen size.
const SVG_NS = 'http://www.w3.org/2000/svg';
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
let chartCount = 0;

function svgElement(name, attributes) {
  const element = document.createElementNS(SVG_NS, name);
  Object.entries(attributes || {}).forEach(([key, value]) => element.setAttribute(key, value));
  return element;
}

function niceStep(raw, integers) {
  const power = Math.pow(10, Math.floor(Math.log10(raw)));
  const steps = integers ? [1, 2, 5, 10] : [1, 2, 2.5, 5, 10];
  const step = steps.find((candidate) => raw <= candidate * power + 1e-12) * power;
  return integers ? Math.max(1, Math.round(step)) : step;
}

function decimalsOf(value) {
  let decimals = 0;
  while (decimals < 6 && Math.abs(Math.round(value * 10 ** decimals) - value * 10 ** decimals) > 1e-7) decimals += 1;
  return decimals;
}

function tickFormatter(format, step) {
  if (format === 'usd') {
    const digits = Math.max(2, decimalsOf(step));
    const money = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', minimumFractionDigits: digits, maximumFractionDigits: digits });
    return (value) => money.format(value);
  }
  const count = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
  return (value) => (value >= 10000 ? `${count.format(value / 1000)}K` : count.format(value));
}

function setupChart(root) {
  const source = document.getElementById(root.dataset.chartSource);
  if (!source) return;
  let data;
  try {
    data = JSON.parse(source.textContent);
  } catch (error) {
    return;
  }
  if (!data || !Array.isArray(data.points) || data.points.length === 0) return;

  const id = `chart-${chartCount += 1}`;
  const tooltip = document.createElement('div');
  tooltip.className = 'chart-tooltip';
  tooltip.setAttribute('aria-hidden', 'true');
  const live = document.createElement('div');
  live.className = 'visually-hidden';
  live.setAttribute('aria-live', 'polite');
  root.tabIndex = 0;
  root.append(tooltip, live);

  let layout = null;
  let active = -1;
  let animated = false;
  let drawnWidth = 0;

  function draw() {
    const width = Math.floor(root.clientWidth);
    if (width < 120 || width === drawnWidth) return;
    drawnWidth = width;
    const height = width < 520 ? 190 : 230;
    const values = data.points.flatMap((point) => (point.missing ? [] : point.values));
    const maximum = Math.max(0, ...values);
    const integers = data.format !== 'usd';
    const step = maximum > 0 ? niceStep(maximum / 3, integers) : (integers ? 1 : 0.01);
    const top = Math.max(step, Math.ceil(maximum / step - 1e-9) * step);
    const format = tickFormatter(data.format, step);
    const ticks = [];
    for (let index = 0; index * step <= top + step / 2; index += 1) ticks.push(Number((index * step).toFixed(6)));

    const margin = { top: 10, right: 6, bottom: 26 };
    margin.left = Math.max(...ticks.map((tick) => format(tick).length)) * 6.4 + 12;
    const plotWidth = width - margin.left - margin.right;
    const plotHeight = height - margin.top - margin.bottom;
    const baseline = margin.top + plotHeight;
    const count = data.points.length;
    const band = plotWidth / count;
    const seriesCount = data.series.length;
    const barWidth = Math.max(2, Math.min(24, (band * 0.72 - (seriesCount - 1) * 2) / seriesCount));
    const groupWidth = barWidth * seriesCount + (seriesCount - 1) * 2;
    const y = (value) => baseline - (value / top) * plotHeight;

    const svg = svgElement('svg', { width, height, viewBox: `0 0 ${width} ${height}`, 'aria-hidden': 'true', focusable: 'false' });
    const defs = svgElement('defs');
    data.series.forEach((series, index) => {
      const pattern = svgElement('pattern', { id: `${id}-hatch-${index}`, width: 5, height: 5, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' });
      pattern.append(svgElement('rect', { width: 5, height: 5, class: `hatch-bg-${index}` }));
      pattern.append(svgElement('line', { x1: 1, y1: 0, x2: 1, y2: 5, 'stroke-width': 2, class: `hatch-${index}` }));
      defs.append(pattern);
    });
    svg.append(defs);

    ticks.forEach((tick, index) => {
      const tickY = Math.round(y(tick)) + 0.5;
      svg.append(svgElement('line', { x1: margin.left, x2: width - margin.right, y1: tickY, y2: tickY, class: index === 0 ? 'chart-axis' : 'chart-grid' }));
      const label = svgElement('text', { x: margin.left - 8, y: tickY + 4, 'text-anchor': 'end', class: 'chart-tick' });
      label.textContent = format(tick);
      svg.append(label);
    });

    const highlight = svgElement('rect', { x: 0, y: margin.top, width: band, height: plotHeight, rx: 4, class: 'chart-highlight' });
    svg.append(highlight);

    const bars = [];
    data.points.forEach((point, index) => {
      const groupStart = margin.left + band * index + (band - groupWidth) / 2;
      bars[index] = [];
      if (point.missing) return;
      point.values.forEach((value, series) => {
        if (!(value > 0)) return;
        const barHeight = Math.max(2, baseline - y(value));
        const x = groupStart + series * (barWidth + 2);
        const radius = Math.min(4, barWidth / 2, barHeight);
        const path = svgElement('path', {
          d: `M${x},${baseline}V${baseline - barHeight + radius}Q${x},${baseline - barHeight} ${x + radius},${baseline - barHeight}`
            + `H${x + barWidth - radius}Q${x + barWidth},${baseline - barHeight} ${x + barWidth},${baseline - barHeight + radius}V${baseline}Z`,
          class: `chart-bar series-${series}`,
        });
        if (point.partial) path.style.fill = `url(#${id}-hatch-${series})`;
        if (!animated && !reducedMotion.matches) {
          path.classList.add('grow');
          path.style.animationDelay = `${index * 16}ms`;
        }
        bars[index].push(path);
        svg.append(path);
      });
    });

    // Label as many periods as fit, always including the most recent one.
    const labelWidth = Math.max(...data.points.map((point) => point.axis.length)) * 6.6 + 10;
    const every = Math.max(1, Math.ceil(labelWidth / band));
    data.points.forEach((point, index) => {
      if ((count - 1 - index) % every !== 0) return;
      const center = margin.left + band * (index + 0.5);
      const x = Math.min(width - margin.right - labelWidth / 2 + 5, Math.max(margin.left + labelWidth / 2 - 5, center));
      const label = svgElement('text', { x, y: height - 7, 'text-anchor': 'middle', class: 'chart-tick' });
      label.textContent = point.axis;
      svg.append(label);
    });

    // The whole plot is the hover and touch target; the pointer snaps to the
    // nearest period, so a finger can scrub across the columns.
    svg.append(svgElement('rect', { x: margin.left, y: 0, width: plotWidth, height, class: 'chart-hit' }));
    const track = (event) => {
      const offset = event.clientX - svg.getBoundingClientRect().left - margin.left;
      if (offset < 0 || offset > plotWidth) return;
      const index = Math.min(count - 1, Math.floor(offset / band));
      if (index !== active || !tooltip.classList.contains('is-visible')) show(index, false);
    };
    svg.addEventListener('pointermove', track);
    svg.addEventListener('pointerdown', track);
    svg.addEventListener('pointerleave', (event) => {
      if (event.pointerType !== 'touch' && !root.matches(':focus-visible')) hide();
    });

    const previous = root.querySelector('svg');
    if (previous) previous.replaceWith(svg); else root.prepend(svg);
    layout = { margin, band, highlight, bars, width };
    if (!animated) window.setTimeout(() => { animated = true; }, 900);
    if (active >= 0) show(active, false);
  }

  function show(index, announce) {
    if (!layout) return;
    active = index;
    const point = data.points[index];
    root.classList.add('has-active');
    layout.highlight.setAttribute('x', layout.margin.left + layout.band * index);
    layout.highlight.setAttribute('width', layout.band);
    layout.bars.forEach((group, groupIndex) => group.forEach((bar) => bar.classList.toggle('is-active', groupIndex === index)));

    tooltip.replaceChildren();
    const title = document.createElement('span');
    title.className = 'chart-tooltip-title';
    title.textContent = point.title;
    tooltip.append(title);
    data.series.forEach((series, seriesIndex) => {
      const row = document.createElement('div');
      row.className = 'chart-tooltip-row';
      const key = document.createElement('i');
      key.className = `chart-tooltip-key series-${seriesIndex}`;
      const value = document.createElement('strong');
      value.textContent = point.display[seriesIndex];
      row.append(key, value);
      if (data.series.length > 1 || point.missing) {
        const label = document.createElement('span');
        label.textContent = point.missing ? '' : series.label;
        row.append(label);
      }
      tooltip.append(row);
    });
    (point.details || []).forEach((detail) => {
      const line = document.createElement('span');
      line.className = 'chart-tooltip-detail';
      line.textContent = detail;
      tooltip.append(line);
    });
    if (point.note) {
      const note = document.createElement('span');
      note.className = 'chart-tooltip-note';
      note.textContent = point.note;
      tooltip.append(note);
    }

    tooltip.classList.add('is-visible');
    const center = layout.margin.left + layout.band * (index + 0.5);
    const tipWidth = tooltip.offsetWidth;
    let left = center + layout.band / 2 + 8;
    if (left + tipWidth > layout.width) left = center - layout.band / 2 - 8 - tipWidth;
    tooltip.style.left = `${Math.max(0, left)}px`;
    tooltip.style.top = `${layout.margin.top}px`;

    if (announce) {
      const parts = data.series.map((series, seriesIndex) => `${series.label} ${point.display[seriesIndex]}`);
      live.textContent = [point.title, ...parts, ...(point.details || []), point.note].filter(Boolean).join(', ');
    }
  }

  function hide() {
    active = -1;
    root.classList.remove('has-active');
    tooltip.classList.remove('is-visible');
    if (layout) layout.bars.forEach((group) => group.forEach((bar) => bar.classList.remove('is-active')));
  }

  root.addEventListener('focus', () => {
    if (root.matches(':focus-visible')) show(active >= 0 ? active : data.points.length - 1, true);
  });
  root.addEventListener('blur', hide);
  root.addEventListener('keydown', (event) => {
    const last = data.points.length - 1;
    const moves = { ArrowLeft: active - 1, ArrowRight: active + 1, Home: 0, End: last };
    if (event.key in moves) {
      event.preventDefault();
      show(Math.min(last, Math.max(0, moves[event.key])), true);
    } else if (event.key === 'Escape' && active >= 0) {
      event.stopPropagation();
      event.preventDefault();
      hide();
    }
  });
  document.addEventListener('pointerdown', (event) => {
    if (!root.contains(event.target)) hide();
  });

  // Replay the entrance each time a dialog containing the chart opens.
  const dialog = root.closest('dialog');
  if (dialog) {
    dialog.addEventListener('close', () => {
      hide();
      drawnWidth = 0;
      animated = false;
    });
  }

  if ('ResizeObserver' in window) {
    new ResizeObserver(() => window.requestAnimationFrame(draw)).observe(root);
  } else {
    window.addEventListener('resize', draw);
  }
  draw();
}

document.querySelectorAll('[data-chart-source]').forEach(setupChart);

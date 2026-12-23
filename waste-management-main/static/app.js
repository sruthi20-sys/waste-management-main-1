// Waste2Worth client-side interactions (flash dismissal, favorites, comparison bar)

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}

function getCompareIds() {
  try {
    const raw = JSON.parse(localStorage.getItem('w2w_compare') || '[]');
    return Array.isArray(raw) ? raw.map(String) : [];
  } catch {
    return [];
  }
}

function saveCompareIds(ids) {
  const unique = [...new Set(ids.map(String))].slice(0, 4);
  localStorage.setItem('w2w_compare', JSON.stringify(unique));
  syncCompareUI();
}

function syncCompareUI() {
  const ids = getCompareIds();
  const bar = document.getElementById('compare-bar');
  const count = document.getElementById('compare-count');
  const go = document.getElementById('compare-go');

  if (bar && count && go) {
    bar.hidden = ids.length === 0;
    count.textContent = String(ids.length);
    go.href = '/compare?ids=' + encodeURIComponent(ids.join(','));
  }

  document.querySelectorAll('.compare-input').forEach((cb) => {
    cb.checked = ids.includes(String(cb.value));
  });
}

function handleCompareToggle(checkbox) {
  const id = String(checkbox.value);
  let ids = getCompareIds();
  if (checkbox.checked) {
    if (ids.length >= 4 && !ids.includes(id)) {
      checkbox.checked = false;
      alert('You can compare up to 4 materials side by side.');
      return;
    }
    if (!ids.includes(id)) ids.push(id);
  } else {
    ids = ids.filter((x) => x !== id);
  }
  saveCompareIds(ids);
}

function clearCompare() {
  localStorage.removeItem('w2w_compare');
  syncCompareUI();
}

async function toggleFavorite(btn) {
  const id = btn.getAttribute('data-id');
  if (!id) return;
  try {
    const res = await fetch(`/favorite/${id}`, {
      method: 'POST',
      headers: {
        'X-CSRF-Token': getCsrfToken(),
        'X-Requested-With': 'fetch',
      },
    });
    if (!res.ok) return;
    const data = await res.json();
    btn.classList.toggle('saved', data.saved);
    btn.textContent = data.saved ? '♥' : '♡';
  } catch (err) {
    console.error('Could not update saved state:', err);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  syncCompareUI();

  // Auto-dismiss flash alerts after 5.5 seconds
  document.querySelectorAll('.flash').forEach((el) => {
    setTimeout(() => {
      el.style.transition = 'opacity 0.25s ease';
      el.style.opacity = '0';
      setTimeout(() => el.remove(), 260);
    }, 5500);
  });
});

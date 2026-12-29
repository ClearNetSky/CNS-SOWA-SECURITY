// Choices to pause the protection, used by the top bar and the dashboard
import { t } from './i18n.js';
import { setProtection } from './state.js';

function untilMidnight() {
  const now = new Date();
  const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
  return Math.max(1, Math.ceil((midnight - now) / 60000));
}

export const pauseItems = () => [
  [t('For 10 minutes'), () => 10], [t('For 30 minutes'), () => 30], [t('For 1 hour'), () => 60], [t('Until midnight'), untilMidnight],
].map(([label, minutes]) => ({ label, icon: 'clock', onClick: () => setProtection({ pause: minutes() }) }));

/* LockTalk — AI Threat Detection
   ================================
   Runs a REAL scikit-learn-trained RandomForestClassifier entirely in the
   browser. The model (window.LOCKTALK_THREAT_MODEL, loaded from
   js/model-data.js) was trained in Python on a small, hand-labeled
   DEMONSTRATION dataset (see ml/dataset.py in the repo) — not a real-world
   breach corpus. Cross-validated accuracy on that small set was measured at
   training time (see ml/train.py output) and is exposed here as
   LockTalkThreat.modelInfo(), never invented.

   Why this is safe for an E2E encrypted app: classification runs AFTER a
   message is decrypted, locally, on the reading device. The model and this
   script never make a network call and never see any other user's
   ciphertext — only the plaintext already visible on this screen.
*/
(function () {
  const URGENT_WORDS = ['urgent', 'immediately', 'act now', 'expire', 'suspend',
    'verify your', 'confirm your', 'right away', 'act fast', 'limited time'];
  const REWARD_WORDS = ['won', 'winner', 'congratulations', 'free ', 'gift card',
    'prize', 'claim your', 'lucky', 'selected'];
  const CRED_WORDS = ['password', 'otp', ' pin', 'ssn', 'card number', 'login',
    'bank account', 'social security', 'card details'];
  const CLICK_PHRASES = ['click here', 'click the link', 'follow this link', 'enter your'];

  function countOcc(str, sub) {
    if (!sub) return 0;
    let count = 0, pos = 0;
    while ((pos = str.indexOf(sub, pos)) !== -1) { count++; pos += sub.length; }
    return count;
  }
  function sumCount(str, words) { return words.reduce((s, w) => s + countOcc(str, w), 0); }

  // Must mirror ml/features.py exactly — same features the model was trained on.
  function extractFeatures(text) {
    const t = text.toLowerCase();
    const length = text.length;
    const num_urls = (t.match(/(https?:\/\/|www\.)/g) || []).length + countOcc(t, '[link]');
    const num_exclaim = (text.match(/!/g) || []).length;
    const num_digits = (text.match(/[0-9]/g) || []).length;
    const has_money = (text.includes('$') || t.includes('money') || t.includes('cash')) ? 1 : 0;
    const urgent_count = sumCount(t, URGENT_WORDS);
    const reward_count = sumCount(t, REWARD_WORDS);
    const cred_count = sumCount(t, CRED_WORDS);
    const letters = text.split('').filter((c) => /[a-zA-Z]/.test(c));
    const capsCount = letters.filter((c) => /[A-Z]/.test(c)).length;
    const caps_ratio = letters.length ? capsCount / letters.length : 0;
    const has_click_phrase = CLICK_PHRASES.some((p) => t.includes(p)) ? 1 : 0;
    return { length, num_urls, num_exclaim, num_digits, has_money, urgent_count, reward_count, cred_count, caps_ratio, has_click_phrase };
  }

  function featuresToArray(f, order) { return order.map((name) => f[name]); }

  function predictTree(tree, arr) {
    let i = 0;
    let guard = 0;
    while (!tree[i].leaf) {
      const node = tree[i];
      i = arr[node.feature] <= node.threshold ? node.left : node.right;
      if (++guard > 1000) break; // safety against any malformed tree
    }
    return tree[i].class;
  }

  function reasonFor(f, predictedClass) {
    const signals = [];
    if (f.num_urls > 0) signals.push('contains a link');
    if (f.urgent_count > 0) signals.push("uses urgency language (e.g. 'act now' / 'verify immediately')");
    if (f.reward_count > 0) signals.push('promises a reward, prize or gift');
    if (f.cred_count > 0) signals.push('asks for a password, PIN or card details');
    if (f.has_click_phrase) signals.push("contains a 'click here' style call to action");
    if (f.caps_ratio > 0.3 && f.length > 8) signals.push('uses excessive capital letters');
    if (f.num_exclaim >= 2) signals.push('uses multiple exclamation marks');
    if (f.has_money) signals.push('mentions money directly');

    if (!signals.length) {
      return predictedClass === 'safe'
        ? 'No suspicious patterns detected (no links, urgency language, reward claims or credential requests).'
        : 'Flagged by the model\u2019s learned feature combination, though no single obvious signal stood out.';
    }
    return 'Detected: ' + signals.join(', ') + '.';
  }

  function classify(text) {
    const model = window.LOCKTALK_THREAT_MODEL;
    if (!model) return { label: 'safe', confidence: 0, reason: 'Model not loaded.', votes: [0, 0, 0] };
    const f = extractFeatures(text || '');
    const arr = featuresToArray(f, model.featureNames);
    const votes = [0, 0, 0];
    for (const tree of model.trees) votes[predictTree(tree, arr)]++;
    const total = model.trees.length;
    let best = 0;
    for (let c = 1; c < votes.length; c++) if (votes[c] > votes[best]) best = c;
    const label = model.classes[best];
    const confidence = total ? votes[best] / total : 0;
    return {
      label, confidence,
      probabilities: votes.map((v) => (total ? v / total : 0)),
      reason: reasonFor(f, label),
      features: f,
    };
  }

  function modelInfo() {
    const m = window.LOCKTALK_THREAT_MODEL;
    if (!m) return null;
    return {
      nTrees: m.nTrees, trainedOn: m.trainedOn,
      cvAccuracyMean: m.cvAccuracyMean, cvAccuracyStd: m.cvAccuracyStd,
      classes: m.classes, featureNames: m.featureNames,
    };
  }

  window.LockTalkThreat = { classify, modelInfo, extractFeatures };
})();

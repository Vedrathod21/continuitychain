import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'packages/**/*', 'integrations/**/*'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];

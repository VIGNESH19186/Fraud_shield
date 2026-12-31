const fs = db.getSiblingDB('fraudshield');
['users', 'transactions', 'risk_assessments', 'fraud_alerts', 'investigation_cases',
 'investigation_notes', 'detection_rules', 'transaction_relationships', 'reports',
 'audit_logs', 'system_settings'].forEach(name => fs.createCollection(name));
fs.transactions.createIndex({ transaction_id: 1 }, { unique: true });
fs.users.createIndex({ email: 1 }, { unique: true });

from sqlalchemy import create_engine, text
engine = create_engine('mysql+pymysql://root:root@localhost:3306/sistema_phishing')
conn = engine.connect()
conn.execute(text("ALTER TABLE regla MODIFY COLUMN tipo ENUM('heuristica', 'regex', 'keyword', 'PATRON') NOT NULL DEFAULT 'keyword';"))
conn.commit()
print('DB_Fix_Success!')

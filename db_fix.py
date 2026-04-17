from sqlalchemy import create_engine, text
engine = create_engine('mysql+pymysql://root:root@localhost:3306/sistema_phishing')
conn = engine.connect()
conn.execute(text("ALTER TABLE mensaje MODIFY COLUMN metodo_carga ENUM('eml', 'manual', 'gmail') NOT NULL DEFAULT 'manual';"))
conn.commit()
print('DB_Fix_Success!')

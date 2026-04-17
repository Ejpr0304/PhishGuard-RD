from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.database import get_db
from app.models import Regla
from app.schemas import ReglaCreate, ReglaUpdate, ReglaResponse
from app.services.auth_service import get_current_user

router = APIRouter(
    prefix="/rules",
    tags=["Reglas"],
    dependencies=[Depends(get_current_user)]
)

@router.get("/", response_model=List[ReglaResponse])
def get_rules(db: Session = Depends(get_db)):
    return db.query(Regla).all()

@router.get("/stats")
def get_rule_stats(db: Session = Depends(get_db)):
    from sqlalchemy import func
    from app.models import ResultadoRegla, ResultadoScaneo, Mensaje, Clasificacion
    
    rules = db.query(Regla).all()
    stats = []
    
    for rule in rules:
        total_activations = db.query(ResultadoRegla).filter(
            ResultadoRegla.reglaID == rule.reglaID,
            ResultadoRegla.activada == True
        ).count()
        
        phishing_activations = db.query(ResultadoRegla).join(
            ResultadoScaneo, ResultadoRegla.mensajeID == ResultadoScaneo.mensajeID
        ).filter(
            ResultadoRegla.reglaID == rule.reglaID,
            ResultadoRegla.activada == True,
            ResultadoScaneo.clasificacion == Clasificacion.PHISHING
        ).count()
        
        effectiveness = (phishing_activations / total_activations * 100) if total_activations > 0 else 0
        
        stats.append({
            "reglaID": rule.reglaID,
            "nombre": rule.nombre,
            "total_activations": total_activations,
            "phishing_activations": phishing_activations,
            "effectiveness": effectiveness
        })
        
    stats.sort(key=lambda x: x["effectiveness"], reverse=True)
    return {"stats": stats}

@router.post("/", response_model=ReglaResponse, status_code=status.HTTP_201_CREATED)
def create_rule(regla: ReglaCreate, db: Session = Depends(get_db)):
    db_regla = Regla(**regla.model_dump())
    db.add(db_regla)
    db.commit()
    db.refresh(db_regla)
    return db_regla

@router.put("/{regla_id}", response_model=ReglaResponse)
def update_rule(regla_id: int, regla: ReglaUpdate, db: Session = Depends(get_db)):
    db_regla = db.query(Regla).filter(Regla.reglaID == regla_id).first()
    if not db_regla:
        raise HTTPException(status_code=404, detail="Regla no encontrada")
    
    for key, value in regla.model_dump().items():
        setattr(db_regla, key, value)
        
    db.commit()
    db.refresh(db_regla)
    return db_regla

@router.delete("/{regla_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(regla_id: int, db: Session = Depends(get_db)):
    db_regla = db.query(Regla).filter(Regla.reglaID == regla_id).first()
    if not db_regla:
        raise HTTPException(status_code=404, detail="Regla no encontrada")
    
    db.delete(db_regla)
    db.commit()
    return
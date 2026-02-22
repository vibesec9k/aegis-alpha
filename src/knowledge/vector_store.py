# src/knowledge/vector_store.py
import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer
import json
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime
import hashlib
from loguru import logger

class VectorStore:
    """Vector database for semantic search on exploit context"""
    
    def __init__(self, persist_dir: Path):
        self.persist_dir = persist_dir
        self.persist_dir.mkdir(exist_ok=True, parents=True)
        
        # Initialize ChromaDB
        self.client = chromadb.PersistentClient(
            path=str(persist_dir / "chroma"),
            settings=Settings(anonymized_telemetry=False)
        )
        
        # Initialize embedding model
        self.embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
        
        # Create or get collection
        self.collection = self.client.get_or_create_collection(
            name="exploit_context",
            metadata={"hnsw:space": "cosine"}
        )
    
    def add_document(self, text: str, metadata: Dict[str, Any]):
        """Add document to vector store"""
        # Generate document ID from hash
        doc_id = hashlib.md5(text.encode()).hexdigest()
        
        # Check if already exists
        existing = self.collection.get(ids=[doc_id])
        if existing and existing['ids']:
            return doc_id
        
        # Generate embedding
        embedding = self.embedding_model.encode(text).tolist()
        
        # Add to collection
        self.collection.add(
            embeddings=[embedding],
            documents=[text],
            metadatas=[metadata],
            ids=[doc_id]
        )
        
        return doc_id
    
    def add_exploit_writeup(self, title: str, content: str, 
                            cves: List[str], source: str, url: str = ""):
        """Add exploit writeup to vector store"""
        metadata = {
            'title': title,
            'source': source,
            'url': url,
            'cve_list': ','.join(cves),
            'date_added': datetime.now().isoformat(),
            'type': 'exploit_writeup'
        }
        
        return self.add_document(content, metadata)
    
    def search_similar(self, query: str, n_results: int = 5, 
                       filter_cve: Optional[str] = None) -> List[Dict]:
        """Search for similar documents"""
        # Generate query embedding
        query_embedding = self.embedding_model.encode(query).tolist()
        
        # Prepare filter
        where = None
        if filter_cve:
            where = {"cve_list": {"$contains": filter_cve}}
        
        # Search
        results = self.collection.query(
            query_embeddings=[query_embedding],
            n_results=n_results,
            where=where
        )
        
        # Format results
        formatted = []
        if results['ids']:
            for i in range(len(results['ids'][0])):
                formatted.append({
                    'id': results['ids'][0][i],
                    'document': results['documents'][0][i],
                    'metadata': results['metadatas'][0][i],
                    'distance': results['distances'][0][i] if results.get('distances') else None
                })
        
        return formatted
    
    def search_by_cve(self, cve_id: str, n_results: int = 10) -> List[Dict]:
        """Search documents related to specific CVE"""
        where = {"cve_list": {"$contains": cve_id}}
        
        results = self.collection.query(
            query_texts=[cve_id],
            n_results=n_results,
            where=where
        )
        
        formatted = []
        if results['ids']:
            for i in range(len(results['ids'][0])):
                formatted.append({
                    'id': results['ids'][0][i],
                    'document': results['documents'][0][i],
                    'metadata': results['metadatas'][0][i]
                })
        
        return formatted
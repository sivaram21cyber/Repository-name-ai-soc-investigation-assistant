"""
Playbook Vector Engine

Semantic search for playbook matching using sentence-transformers
and ChromaDB for vector storage and similarity search.
"""

import os
import json
from typing import List, Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

# Lazy imports for optional dependencies
chromadb = None
SentenceTransformer = None


def _load_dependencies():
    """Lazily load heavy dependencies."""
    global chromadb, SentenceTransformer
    
    if chromadb is None:
        try:
            import chromadb as _chromadb
            chromadb = _chromadb
        except ImportError:
            logger.error("chromadb not installed. Run: pip install chromadb")
            raise
    
    if SentenceTransformer is None:
        try:
            from sentence_transformers import SentenceTransformer as _ST
            SentenceTransformer = _ST
        except ImportError:
            logger.error("sentence-transformers not installed. Run: pip install sentence-transformers")
            raise


class PlaybookVectorEngine:
    """
    Semantic playbook matching using vector embeddings.
    """
    
    def __init__(
        self,
        playbooks_dir: str = None,
        vector_store_dir: str = None,
        model_name: str = "all-MiniLM-L6-v2"
    ):
        """
        Initialize the vector engine.
        
        Args:
            playbooks_dir: Directory containing playbook JSON files
            vector_store_dir: Directory for ChromaDB persistence
            model_name: Sentence transformer model name
        """
        _load_dependencies()
        
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
        if playbooks_dir is None:
            playbooks_dir = os.path.join(base_dir, 'data', 'playbooks')
        if vector_store_dir is None:
            vector_store_dir = os.path.join(base_dir, 'vector_store', 'chroma_db')
        
        self.playbooks_dir = playbooks_dir
        self.vector_store_dir = vector_store_dir
        self.model_name = model_name
        
        # Initialize sentence transformer
        logger.info(f"Loading embedding model: {model_name}")
        self.encoder = SentenceTransformer(model_name)
        
        # Initialize ChromaDB
        os.makedirs(vector_store_dir, exist_ok=True)
        self.client = chromadb.PersistentClient(path=vector_store_dir)
        
        # Get or create collection
        self.collection = self.client.get_or_create_collection(
            name="playbooks",
            metadata={"hnsw:space": "cosine"}
        )
        
        # Index playbooks if collection is empty
        if self.collection.count() == 0:
            self._index_playbooks()
    
    def _index_playbooks(self):
        """
        Load and index all playbooks into ChromaDB.
        """
        if not os.path.exists(self.playbooks_dir):
            logger.warning(f"Playbooks directory not found: {self.playbooks_dir}")
            return
        
        documents = []
        metadatas = []
        ids = []
        
        for filename in os.listdir(self.playbooks_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(self.playbooks_dir, filename)
                try:
                    with open(filepath, 'r') as f:
                        playbook = json.load(f)
                    
                    # Create searchable text from playbook
                    search_text = self._create_search_text(playbook)
                    
                    documents.append(search_text)
                    metadatas.append({
                        'name': playbook.get('name', ''),
                        'filename': filename,
                        'keywords': ','.join(playbook.get('keywords', [])),
                        'mitre_techniques': ','.join(playbook.get('mitre_techniques', []))
                    })
                    ids.append(filename.replace('.json', ''))
                    
                except Exception as e:
                    logger.error(f"Error processing playbook {filename}: {e}")
        
        if documents:
            # Generate embeddings
            embeddings = self.encoder.encode(documents).tolist()
            
            # Add to collection
            self.collection.add(
                documents=documents,
                embeddings=embeddings,
                metadatas=metadatas,
                ids=ids
            )
            logger.info(f"Indexed {len(documents)} playbooks")
    
    def _create_search_text(self, playbook: Dict[str, Any]) -> str:
        """
        Create a searchable text representation of a playbook.
        """
        parts = [
            playbook.get('name', ''),
            playbook.get('description', ''),
            ' '.join(playbook.get('keywords', [])),
            ' '.join(playbook.get('mitre_techniques', [])),
            ' '.join(playbook.get('investigation_steps', [])[:3]),
        ]
        return ' '.join(parts)
    
    def search(self, query: str, n_results: int = 3) -> List[Dict[str, Any]]:
        """
        Search for relevant playbooks using semantic similarity.
        
        Args:
            query: Search query (alert text)
            n_results: Number of results to return
            
        Returns:
            List of matching playbooks with scores
        """
        if not query:
            return []
        
        # Generate query embedding
        query_embedding = self.encoder.encode([query]).tolist()
        
        # Search in ChromaDB
        results = self.collection.query(
            query_embeddings=query_embedding,
            n_results=n_results,
            include=['documents', 'metadatas', 'distances']
        )
        
        matches = []
        if results['ids'] and results['ids'][0]:
            for i, doc_id in enumerate(results['ids'][0]):
                # Load full playbook
                playbook = self._load_playbook(doc_id)
                if playbook:
                    playbook['_similarity_score'] = 1 - results['distances'][0][i]  # Convert distance to similarity
                    matches.append(playbook)
        
        return matches
    
    def _load_playbook(self, playbook_id: str) -> Optional[Dict[str, Any]]:
        """
        Load a playbook from disk by ID.
        """
        filepath = os.path.join(self.playbooks_dir, f"{playbook_id}.json")
        if os.path.exists(filepath):
            try:
                with open(filepath, 'r') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Error loading playbook {playbook_id}: {e}")
        return None
    
    def get_best_match(self, query: str) -> Optional[Dict[str, Any]]:
        """
        Get the single best matching playbook.
        
        Args:
            query: Search query
            
        Returns:
            Best matching playbook or None
        """
        results = self.search(query, n_results=1)
        return results[0] if results else None
    
    def reindex(self):
        """
        Reindex all playbooks (clear and rebuild).
        """
        # Delete existing collection
        try:
            self.client.delete_collection("playbooks")
        except:
            pass
        
        # Recreate collection
        self.collection = self.client.get_or_create_collection(
            name="playbooks",
            metadata={"hnsw:space": "cosine"}
        )
        
        # Reindex
        self._index_playbooks()

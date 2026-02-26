"""Zip bomb detection and prevention for file uploads"""

import os
import gzip
import zipfile
import bz2
import lzma
from pathlib import Path
from typing import Optional

# Security configuration constants
MAX_UPLOAD_SIZE_MB = 50  # Maximum compressed file size
MAX_DECOMPRESSED_SIZE_MB = 500  # Maximum decompressed size
MAX_COMPRESSION_RATIO = 100  # Alert if ratio exceeds this
CHUNK_SIZE = 1024 * 1024  # 1MB chunks for streaming


class ZipBombError(ValueError):
    """Raised when a zip bomb is detected"""
    pass


class ZipBombValidator:
    """Detects and prevents zip bomb attacks on compressed files"""
    
    def __init__(
        self,
        max_upload_mb: int = MAX_UPLOAD_SIZE_MB,
        max_decompressed_mb: int = MAX_DECOMPRESSED_SIZE_MB,
        max_ratio: int = MAX_COMPRESSION_RATIO,
    ):
        self.max_upload_mb = max_upload_mb
        self.max_decompressed_mb = max_decompressed_mb
        self.max_ratio = max_ratio
    
    @staticmethod
    def is_compressed(file_path: str) -> bool:
        """Check if file has a compressed extension"""
        compressed_extensions = {'.gz', '.bz2', '.zip', '.xz'}
        return Path(file_path).suffix.lower() in compressed_extensions
    
    def validate_file_size(self, file_path: str) -> float:
        """
        Validate compressed file size doesn't exceed limit.
        
        Args:
            file_path: Path to the file
            
        Returns:
            File size in MB
            
        Raises:
            ZipBombError: If file exceeds size limit
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        
        file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
        
        if file_size_mb > self.max_upload_mb:
            raise ZipBombError(
                f"File too large: {file_size_mb:.2f}MB exceeds "
                f"{self.max_upload_mb}MB limit"
            )
        
        return file_size_mb
    
    def estimate_decompressed_size(self, file_path: str) -> float:
        """
        Estimate decompressed size by reading in chunks.
        Stops early if size exceeds limit (zip bomb protection).
        
        Args:
            file_path: Path to compressed file
            
        Returns:
            Decompressed size in MB
            
        Raises:
            ZipBombError: If decompressed size exceeds limit
        """
        suffix = Path(file_path).suffix.lower()
        decompressed_size = 0
        max_bytes = self.max_decompressed_mb * 1024 * 1024
        
        try:
            # Select appropriate decompressor
            if suffix == '.gz':
                file_handle = gzip.open(file_path, 'rb')
            elif suffix == '.bz2':
                file_handle = bz2.open(file_path, 'rb')
            elif suffix == '.xz':
                file_handle = lzma.open(file_path, 'rb')
            elif suffix == '.zip':
                # For zip files, check the first file in archive
                with zipfile.ZipFile(file_path, 'r') as zf:
                    if len(zf.namelist()) == 0:
                        raise ZipBombError("Empty zip file")
                    first_file = zf.namelist()[0]
                    file_handle = zf.open(first_file, 'r')
            else:
                # Not a compressed file we handle
                return 0.0
            
            # Read in chunks to detect zip bombs early
            with file_handle:
                while True:
                    chunk = file_handle.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    decompressed_size += len(chunk)
                    
                    # Stop if exceeds limit (zip bomb detected)
                    if decompressed_size > max_bytes:
                        raise ZipBombError(
                            f"Zip bomb detected: decompressed size exceeds "
                            f"{self.max_decompressed_mb}MB limit"
                        )
            
            return decompressed_size / (1024 * 1024)  # Return in MB
            
        except ZipBombError:
            raise
        except Exception as e:
            raise ZipBombError(f"Failed to validate compressed file: {str(e)}")
    
    def validate_compression_ratio(
        self, compressed_mb: float, decompressed_mb: float
    ) -> None:
        """
        Check if compression ratio is suspicious.
        
        Args:
            compressed_mb: Compressed file size in MB
            decompressed_mb: Decompressed file size in MB
            
        Raises:
            ZipBombError: If ratio exceeds threshold
        """
        if compressed_mb == 0:
            return
        
        ratio = decompressed_mb / compressed_mb
        if ratio > self.max_ratio:
            raise ZipBombError(
                f"Suspicious compression ratio: {ratio:.1f}x exceeds "
                f"{self.max_ratio}x threshold. Possible zip bomb."
            )
    
    def validate(self, file_path: str) -> None:
        """
        Validate file against zip bomb attacks.
        
        Args:
            file_path: Path to file to validate
            
        Raises:
            ZipBombError: If file is detected as zip bomb
        """
        # Layer 1: Check compressed file size
        compressed_size_mb = self.validate_file_size(file_path)
        
        # Layer 2: If compressed, validate decompressed size
        if self.is_compressed(file_path):
            decompressed_size_mb = self.estimate_decompressed_size(file_path)
            
            # Layer 3: Check compression ratio
            self.validate_compression_ratio(compressed_size_mb, decompressed_size_mb)

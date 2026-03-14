import {ChangeDetectionStrategy, Component, signal} from '@angular/core';
import {CommonModule} from '@angular/common';
import {MatIconModule} from '@angular/material/icon';
import {MatButtonModule} from '@angular/material/button';
import {MatProgressBarModule} from '@angular/material/progress-bar';
import JSZip from 'jszip';
import initBrotli from 'brotli-dec-wasm';

interface PESection {
  name: string;
  virtualAddress: number;
  virtualSize: number;
  pointerToRawData: number;
  sizeOfRawData: number;
}

@Component({
  changeDetection: ChangeDetectionStrategy.OnPush,
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, MatIconModule, MatButtonModule, MatProgressBarModule],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  isDragging = signal(false);
  isUploading = signal(false);
  error = signal<string | null>(null);
  success = signal(false);

  onDragOver(event: DragEvent) {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(true);
  }

  onDragLeave(event: DragEvent) {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(false);
  }

  onDrop(event: DragEvent) {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(false);
    
    const files = event.dataTransfer?.files;
    if (files && files.length > 0) {
      this.handleFile(files[0]);
    }
  }

  onFileSelected(event: Event) {
    const input = event.target as HTMLInputElement;
    if (input.files && input.files.length > 0) {
      this.handleFile(input.files[0]);
    }
  }

  async handleFile(file: File) {
    if (!file.name.toLowerCase().endsWith('.exe')) {
      this.error.set('Please upload a Windows executable (.exe) file.');
      return;
    }

    this.error.set(null);
    this.success.set(false);
    this.isUploading.set(true);

    try {
      const arrayBuffer = await file.arrayBuffer();
      const buffer = new Uint8Array(arrayBuffer);
      const dataView = new DataView(arrayBuffer);
      
      const extractedFiles = await this.extractTauriAssets(buffer, dataView);

      if (extractedFiles.length === 0) {
        throw new Error('No Tauri assets found in the provided executable. Make sure it is a Tauri application.');
      }

      const zip = new JSZip();
      extractedFiles.forEach(file => {
        const safePath = file.name.replace(/\\/g, '/');
        zip.file(safePath, file.content);
      });

      const zipBlob = await zip.generateAsync({ type: 'blob' });
      const url = window.URL.createObjectURL(zipBlob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'extracted_assets.zip';
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);

      this.success.set(true);
    } catch (err: unknown) {
      console.error('Extraction error:', err);
      const message = err instanceof Error ? err.message : 'An unexpected error occurred.';
      this.error.set(message);
    } finally {
      this.isUploading.set(false);
    }
  }

  private async extractTauriAssets(buffer: Uint8Array, dataView: DataView) {
    const info = this.getPEInfo(dataView);
    if (!info) return [];

    const { imageBase, sections } = info;
    const rdata = sections.find(s => s.name === '.rdata');
    if (!rdata) return [];

    const brotli = await initBrotli;

    const assets: { name: string; content: Uint8Array }[] = [];
    const ASSET_HEADER_SIZE = 32;
    
    const start = rdata.pointerToRawData;
    const end = rdata.pointerToRawData + rdata.sizeOfRawData;
    const decoder = new TextDecoder();

    let offset = start;
    while (offset + ASSET_HEADER_SIZE <= end) {
      try {
        const namePtr = dataView.getBigUint64(offset, true);
        const nameLen = dataView.getBigUint64(offset + 8, true);
        const dataPtr = dataView.getBigUint64(offset + 16, true);
        const dataSize = dataView.getBigUint64(offset + 24, true);

        if (nameLen > 0n && nameLen < 1024n && dataSize > 0n && dataSize < 100n * 1024n * 1024n) {
          const nameFileOffset = this.resolvePointer(namePtr, sections, imageBase);
          const dataFileOffset = this.resolvePointer(dataPtr, sections, imageBase);

          if (nameFileOffset !== null && dataFileOffset !== null) {
            const nameEnd = nameFileOffset + Number(nameLen);
            const dataEnd = dataFileOffset + Number(dataSize);

            if (nameEnd <= buffer.length && dataEnd <= buffer.length) {
              const nameBytes = buffer.subarray(nameFileOffset, nameEnd);
              const name = decoder.decode(nameBytes);
              
              if (name.startsWith('/')) {
                const compressedData = buffer.subarray(dataFileOffset, dataEnd);
                
                try {
                  const decompressed = brotli.decompress(compressedData);
                  assets.push({
                    name: name.startsWith('/') ? name.substring(1) : name,
                    content: decompressed
                  });
                  
                  offset += ASSET_HEADER_SIZE;
                  continue;
                } catch (e) {
                  // Not valid brotli
                }
              }
            }
          }
        }
      } catch {
        // Ignore read errors
      }
      offset += 8;
    }

    return assets;
  }

  private getPEInfo(dataView: DataView) {
    try {
      const mz = dataView.getUint16(0, true);
      if (mz !== 0x5A4D) return null;

      const peOffset = dataView.getUint32(0x3C, true);
      const peSig = dataView.getUint32(peOffset, true);
      if (peSig !== 0x00004550) return null;

      const numSections = dataView.getUint16(peOffset + 6, true);
      const sizeOfOptionalHeader = dataView.getUint16(peOffset + 20, true);
      
      const optionalHeaderOffset = peOffset + 24;
      const magic = dataView.getUint16(optionalHeaderOffset, true);
      
      let imageBase: bigint;
      if (magic === 0x20B) { // PE32+
        imageBase = dataView.getBigUint64(optionalHeaderOffset + 24, true);
      } else if (magic === 0x10B) { // PE32
        imageBase = BigInt(dataView.getUint32(optionalHeaderOffset + 28, true));
      } else {
        return null;
      }

      const sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;
      const sections: PESection[] = [];
      const decoder = new TextDecoder();

      for (let i = 0; i < numSections; i++) {
        const offset = sectionTableOffset + (i * 40);
        const nameBytes = new Uint8Array(dataView.buffer, dataView.byteOffset + offset, 8);
        const name = decoder.decode(nameBytes).replace(/\0/g, '').trim();
        const virtualSize = dataView.getUint32(offset + 8, true);
        const virtualAddress = dataView.getUint32(offset + 12, true);
        const sizeOfRawData = dataView.getUint32(offset + 16, true);
        const pointerToRawData = dataView.getUint32(offset + 20, true);

        sections.push({
          name,
          virtualAddress,
          virtualSize,
          pointerToRawData,
          sizeOfRawData
        });
      }

      return { imageBase, sections };
    } catch (e) {
      return null;
    }
  }

  private resolvePointer(rawPtr: bigint, sections: PESection[], imageBase: bigint) {
    const rva = Number(rawPtr - imageBase);
    if (rva < 0) return null;

    for (const section of sections) {
      if (rva >= section.virtualAddress && rva < section.virtualAddress + section.virtualSize) {
        return section.pointerToRawData + (rva - section.virtualAddress);
      }
    }
    return null;
  }
}

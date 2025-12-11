#include <windows.h>
#include <iostream>
#include <iomanip>
#include <vector>
#include <string>
#include <cstring>

using namespace std;

// Function to convert RVA to file offset
DWORD RVAToFileOffset(DWORD rva, const vector<IMAGE_SECTION_HEADER>& sections) {
    for (const auto& section : sections) {
        if (rva >= section.VirtualAddress &&
            rva < section.VirtualAddress + section.Misc.VirtualSize) {
            return section.PointerToRawData + (rva - section.VirtualAddress);
        }
    }
    return 0;
}

// Function to get section name
string GetSectionName(const IMAGE_SECTION_HEADER& section) {
    char name[9] = { 0 };
    memcpy(name, section.Name, 8);
    return string(name);
}

// Main function to analyze PE file
bool AnalyzePEFile(const char* filename) {
    // Open file
    HANDLE hFile = CreateFileA(filename, GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        cerr << "Error: Could not open file " << filename << endl;
        return false;
    }

    // Create file mapping
    HANDLE hMapping = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (hMapping == NULL) {
        cerr << "Error: Could not create file mapping" << endl;
        CloseHandle(hFile);
        return false;
    }

    // Map view of file
    LPVOID pData = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (pData == NULL) {
        cerr << "Error: Could not map view of file" << endl;
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return false;
    }

    cout << "\n========================================" << endl;
    cout << "        PE FILE ANALYZER v1.0" << endl;
    cout << "========================================\n" << endl;

    try {
        // Check DOS header
        PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)pData;

        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            cerr << "Error: Not a PE file (MZ signature not found)" << endl;
            throw exception("Invalid PE file");
        }

        cout << "[+] File is a valid PE executable" << endl;
        cout << "[+] DOS Header found at offset 0x0" << endl;

        // Get NT headers
        PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)((PBYTE)pData + pDosHeader->e_lfanew);

        if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE) {
            cerr << "Error: NT header is corrupted" << endl;
            throw exception("Invalid NT header");
        }

        cout << "[+] NT Header found at offset 0x" << hex << pDosHeader->e_lfanew << dec << endl;

        // Determine architecture
        PIMAGE_FILE_HEADER pFileHeader = &pNtHeaders->FileHeader;
        PIMAGE_OPTIONAL_HEADER pOptHeader = &pNtHeaders->OptionalHeader;

        string arch = (pFileHeader->Machine == IMAGE_FILE_MACHINE_I386) ? "x86 (32-bit)" :
            (pFileHeader->Machine == IMAGE_FILE_MACHINE_AMD64) ? "x64 (64-bit)" :
            "Unknown";

        cout << "\n[*] FILE INFORMATION:" << endl;
        cout << "    Architecture: " << arch << " (Machine: 0x" << hex << pFileHeader->Machine << dec << ")" << endl;
        cout << "    Number of Sections: " << pFileHeader->NumberOfSections << endl;
        cout << "    Optional Header Size: " << pFileHeader->SizeOfOptionalHeader << " bytes" << endl;
        cout << "    Characteristics: 0x" << hex << pFileHeader->Characteristics << dec << endl;
        cout << "    PE Type: " << (pOptHeader->Magic == 0x10B ? "PE32 (x86)" :
            pOptHeader->Magic == 0x20B ? "PE32+ (x64)" : "Unknown") << endl;

        // Display Optional Header information
        cout << "\n[*] OPTIONAL HEADER:" << endl;
        cout << "    Image Base: 0x" << hex << pOptHeader->ImageBase << dec << endl;
        cout << "    Section Alignment: 0x" << hex << pOptHeader->SectionAlignment << dec << endl;
        cout << "    File Alignment: 0x" << hex << pOptHeader->FileAlignment << dec << endl;
        cout << "    Entry Point RVA: 0x" << hex << pOptHeader->AddressOfEntryPoint << dec << endl;
        cout << "    Size of Code: " << pOptHeader->SizeOfCode << " bytes" << endl;
        cout << "    Size of Initialized Data: " << pOptHeader->SizeOfInitializedData << " bytes" << endl;

        // Get section headers pointer
        PIMAGE_SECTION_HEADER pSectionHeader = IMAGE_FIRST_SECTION(pNtHeaders);

        // Display section information
        cout << "\n[*] SECTIONS:" << endl;
        cout << "===================================================================" << endl;
        cout << left << setw(12) << "Name"
            << setw(14) << "VirtualAddr"
            << setw(12) << "VirtualSize"
            << setw(12) << "RawSize"
            << setw(14) << "Characteristics" << endl;
        cout << "===================================================================" << endl;

        vector<IMAGE_SECTION_HEADER> sections;
        for (DWORD i = 0; i < pFileHeader->NumberOfSections; i++) {
            sections.push_back(pSectionHeader[i]);

            string secName = GetSectionName(pSectionHeader[i]);
            cout << left << setw(12) << secName
                << "0x" << hex << setw(12) << pSectionHeader[i].VirtualAddress << dec
                << "0x" << hex << setw(10) << pSectionHeader[i].Misc.VirtualSize << dec
                << "0x" << hex << setw(10) << pSectionHeader[i].SizeOfRawData << dec
                << "0x" << hex << setw(12) << pSectionHeader[i].Characteristics << dec << endl;
        }

        // Parse import table
        cout << "\n[*] IMPORT TABLE:" << endl;
        cout << "===================================================================" << endl;

        IMAGE_DATA_DIRECTORY importDir = pOptHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

        if (importDir.VirtualAddress == 0 || importDir.Size == 0) {
            cout << "[!] No import table found in this file" << endl;
        }
        else {
            DWORD importOffset = RVAToFileOffset(importDir.VirtualAddress, sections);
            PIMAGE_IMPORT_DESCRIPTOR pImportDesc =
                (PIMAGE_IMPORT_DESCRIPTOR)((PBYTE)pData + importOffset);

            int dllCount = 0;
            int totalFunctions = 0;

            // Iterate through all DLLs
            while (pImportDesc->Name != 0 && dllCount < 1000) {  // Safety limit
                DWORD nameOffset = RVAToFileOffset(pImportDesc->Name, sections);
                char* dllName = (char*)((PBYTE)pData + nameOffset);

                cout << "\n[DLL] " << dllName << endl;
                cout << "  ILT RVA: 0x" << hex << pImportDesc->OriginalFirstThunk << dec << endl;
                cout << "  IAT RVA: 0x" << hex << pImportDesc->FirstThunk << dec << endl;
                cout << "  Functions:" << endl;

                // Get functions for this DLL
                DWORD iltOffset = RVAToFileOffset(pImportDesc->OriginalFirstThunk, sections);
                PBYTE pILT = (PBYTE)pData + iltOffset;

                int funcCount = 0;
                bool is64bit = (pOptHeader->Magic == 0x20B);
                PULONGLONG pILT64 = (PULONGLONG)pILT;
                PDWORD pILT32 = (PDWORD)pILT;

                while (true) {
                    ULONGLONG iltEntry = is64bit ? *pILT64 : *pILT32;

                    if (iltEntry == 0) break;
                    if (funcCount > 10000) break;  // Safety limit

                    // Check if imported by name or ordinal
                    ULONGLONG ordinalMask = is64bit ? 0x8000000000000000ULL : 0x80000000;

                    if (iltEntry & ordinalMask) {
                        // Import by ordinal
                        DWORD ordinal = (DWORD)(iltEntry & 0xFFFF);
                        cout << "    [ORD] #" << ordinal << endl;
                    }
                    else {
                        // Import by name
                        DWORD nameRVA = (DWORD)(iltEntry & 0x7FFFFFFF);
                        DWORD funcNameOffset = RVAToFileOffset(nameRVA, sections);

                        if (funcNameOffset != 0) {
                            PIMAGE_IMPORT_BY_NAME pImportByName =
                                (PIMAGE_IMPORT_BY_NAME)((PBYTE)pData + funcNameOffset);

                            cout << "    " << pImportByName->Name << " (Hint: " << pImportByName->Hint << ")" << endl;
                        }
                    }

                    if (is64bit) {
                        pILT64++;
                    }
                    else {
                        pILT32++;
                    }
                    funcCount++;
                }

                cout << "  Total: " << funcCount << " functions" << endl;
                totalFunctions += funcCount;

                pImportDesc++;
                dllCount++;
            }

            cout << "\n  Summary: " << dllCount << " DLLs, " << totalFunctions << " total functions" << endl;
        }

        cout << "\n========================================" << endl;
        cout << "     Analysis completed successfully!" << endl;
        cout << "========================================\n" << endl;

    }
    catch (const exception& e) {
        cerr << "Exception: " << e.what() << endl;
    }

    // Cleanup
    UnmapViewOfFile(pData);
    CloseHandle(hMapping);
    CloseHandle(hFile);

    return true;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        cout << "Usage: pe_analyzer.exe <path_to_pe_file>" << endl;
        cout << "\nExamples:" << endl;
        cout << "  pe_analyzer.exe C:\\Windows\\System32\\kernel32.dll" << endl;
        cout << "  pe_analyzer.exe myprogram.exe" << endl;
        cout << "  pe_analyzer.exe C:\\Windows\\System32\\notepad.exe" << endl;
        return 1;
    }

    AnalyzePEFile(argv[1]);
    return 0;
}